/* js/emu-worker.js — эмуляция в Web Worker.
 * Движок (Pei.PeiEngine) крутится здесь своим циклом (chunk + setTimeout(0)),
 * главный поток только рисует: события serial/log/stats/state идут postMessage,
 * снимки регистров/памяти/NV — по запросу. Совместим с inline-режимом app.js
 * (тот же набор событий/команд, но без Worker).
 *
 * Команды (main -> worker):  init {fd, fastDecompress, nvBytes} | run | pause |
 *   step {n} | regs {id} | hex {id, addr, len} | nvGet {id} | mods {id} |
 *   key {scan, unicode, shift, toggle} | mouse {dx, dy, dz, left?, right?} | fbReq |
 *   vdAddFile {name, bytes} | vdRemoveFile {name} | vdLoadRaw {name, bytes} |
 *   vdClear | vdRo {value} | vdInfo {id} | vdGet {id, name} | vdImage {id}
 * События (worker -> main):  boot {ok, rip?, error?, stack?, fw} | serial {lines} |
 *   serialraw {bytes(Uint8Array)} (OVMF: ANSI-поток UART) |
 *   log {lines} | stats {instr, rip, post, running} | state {state, reason?, error?} |
 *   regs {id, snapshot} | hex {id, text} | nv {id, bytes} | mods {id, snap} | error {cmd, error} |
 *   fb {w, h, buf(RGBA, transferable)} | fbmode {w, h} |
 *   diskList {id?, files, info{mode, ro, capacity, ...}} | diskResult {ok, name, error} |
 *   diskFile {id, name, bytes?, error} | diskImage {id, name, bytes?, error}
 * Движок выбирается по образу FD: SEC GUID df1ccef6-... (Ovmf.looksLike) -> OvmfEngine,
 * иначе PeiEngine (EmulatorPkg). boot.fw = 'ovmf' | 'emupkg' — UI по нему строит консоль.
 */
'use strict';
importScripts('constants-data.js', 'guids.js', 'guids-data.js', 'lzma.js', 'tiano.js',
              'fv.js', 'memory.js', 'jit.js', 'pe.js', 'x86.js', 'disasm.js', 'gop.js', 'vga.js', 'hostfs.js',
              'fat.js', 'virtio.js', 'vdisk.js', 'pei.js', 'nv.js', 'modules.js', 'ovmf.js');

const NV_OFF = (self.Nv && self.Nv.NV_FD_OFFSET) || 0xC80000;
const NV_SIZE = (self.Nv && self.Nv.NV_SIZE) || 0x20000;

let eng = null;
let fwKind = null;                  // 'emupkg' (PeiEngine) | 'ovmf' (OvmfEngine) — по образу FD
let modsMon = null;                 // js/modules.js: карта модулей и протоколов
/* Единый виртуальный диск — владеет worker (класс общий с inline-режимом,
 * js/vdisk.js): FAT32 с файлами, вставленными с хоста, либо непрозрачный образ
 * .iso/.img (raw). Гость монтирует fs0: своим стеком PartitionDxe+FatPkg:
 * OVMF — поверх virtio-blk (js/virtio.js), EmulatorPkg — поверх EMU_BLOCK_IO
 * thunk (pei.js buildBlockIoDevice). Движок получает носитель геттером
 * getDisk(): FatDisk при росте меняет .bytes, поэтому геттер читается при
 * каждом обращении гостя. Записи гостя идут прямо в носитель; пересборка
 * partition/FS кэшей — только при загрузке прошивки, т.е. смена образа
 * становится видна после Start/Reset.
 * Носитель живёт здесь, а worker при «Сброс» пересоздаётся, поэтому состояние
 * диска восстанавливает главный поток (app.js) через init.vdState. */
const vdisk = new self.VDisk();
const diskSnap = (id) => Object.assign({ ev: 'diskList' }, vdisk.snapshot(id));
let running = false;
let instr = 0;
let chunk = 200000;                 // инструкций за итерацию цикла (адаптивно, ~100 мс)
let serialQ = [], logQ = [], rawQ = [];
let lastStats = 0;

function send(m, t) { self.postMessage(m, t || []); }
function hx(n) { try { return '0x' + BigInt(n).toString(16); } catch (e) { return String(n); } }
function flush() {
  if (serialQ.length) { send({ ev: 'serial', lines: serialQ }); serialQ = []; }
  if (logQ.length) { send({ ev: 'log', lines: logQ }); logQ = []; }
  if (rawQ.length) {
    const b = Uint8Array.from(rawQ); rawQ = [];
    send({ ev: 'serialraw', bytes: b }, [b.buffer]);
  }
}
function stats(force) {
  const now = Date.now();
  if (!force && now - lastStats < 250) return;
  lastStats = now;
  send({ ev: 'stats', instr, rip: eng && eng.cpu ? hx(eng.cpu.rip) : null,
         post: eng ? (eng.postCode | 0) : 0, running });
}

/* цикл эмуляции: chunk за итерацией, setTimeout(0) — окно для pause/regs/etc. */
let lastFb = 0, wantFb = false;
function maybeFb(force) {
  if (!eng || !eng.gop) return;
  const now = Date.now();
  if (!force && !wantFb && now - lastFb < 250) return;
  const snap = eng.gop.takeSnapshot(force);
  if (!snap) return;
  lastFb = now; wantFb = false;
  send({ ev: 'fb', w: snap.w, h: snap.h, buf: snap.buf }, [snap.buf.buffer]);
}

function loop() {
  if (!running) return;
  let res;
  const t0 = performance.now();
  try {
    res = fwKind === 'ovmf' ? eng.runChunk(chunk) : eng.cpu.run(chunk);
  } catch (e) {
    running = false; flush();
    send({ ev: 'state', state: 'fault', reason: 'exception',
           error: String((e && e.message) || e).slice(0, 300),
           stack: e && e.stack ? String(e.stack).split('\n').slice(0, 3).join(' | ') : '' });
    stats(true);
    return;
  }
  instr += res.count;
  if (res.reason !== 'count') {
    running = false; flush(); maybeFb(true);
    send({ ev: 'state', state: 'stopped', reason: String(res.reason), rip: hx(res.rip),
           error: res.error && res.error.message ? String(res.error.message).slice(0, 300) : '' });
    stats(true);
    return;
  }
  // host->guest: тик таймера и события клавиатуры (аналог потоков WinHost).
  // OvmfEngine доставляет APIC-таймер/HLT сам внутри runChunk.
  if (fwKind !== 'ovmf') try { eng.pumpCallbacks(); } catch (e) {
    running = false; flush();
    send({ ev: 'state', state: 'fault', reason: 'cb-fault',
           error: String((e && e.message) || e).slice(0, 300),
           stack: e && e.stack ? String(e.stack).split('\n').slice(0, 3).join(' | ') : '' });
    stats(true);
    return;
  }
  // Держим итерацию ~100 мс: пауза отзывается быстро, переключений мало.
  const dt = performance.now() - t0;
  const target = Math.round(chunk / Math.max(dt, 1) * 100);
  chunk = Math.max(50000, Math.min(4000000, target || chunk));
  flush();   // каждый такт: «Press any key» и прочие короткие хвосты вывода видны сразу,
             // а не после накопления 4 КБ (на паузе гость молчит, байты залипли бы в rawQ)
  stats(false);
  maybeFb(false);
  setTimeout(loop, 0);
}

function regsSnap() {
  const c = eng.cpu;
  const o = {};
  for (const r of ['rip', 'rax', 'rbx', 'rcx', 'rdx', 'rsp', 'rbp', 'rsi', 'rdi',
    'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']) o[r] = hx(c[r]);
  o.flags = Object.assign({}, c.flags || {});
  return o;
}

/* код вокруг RIP для вкладки Registers: дизассемблер js/disasm.js по живой памяти;
 * модуль по адресу — из карты ModuleMonitor (есть только для PeiEngine) */
function codeSnap() {
  if (!self.Dis) return null;
  const rip = Number(eng.cpu.rip);
  const rd = (a) => { try { return eng.mem.readU8(a) | 0; } catch (e) { return -1; } };
  const at = modsMon ? (a) => { const mo = modsMon.moduleAt(a);
    return mo ? { name: mo.name, base: mo.base, entry: mo.entry } : null; } : null;
  return self.Dis.context(rd, rip, at);
}

function hexdumpText(addr, len) {
  let out = '';
  for (let o = 0; o < len; o += 16) {
    const a = addr + o;
    let hexPart = '', asc = '';
    for (let i = 0; i < 16; i++) {
      let b = -1;
      try { b = eng.mem.readU8(a + i); } catch (e) {}
      hexPart += b < 0 ? ' -- ' : b.toString(16).padStart(2, '0') + ' ';
      asc += b >= 32 && b < 127 ? String.fromCharCode(b) : '.';
    }
    out += '0x' + a.toString(16).padStart(8, '0') + '  ' + hexPart + '|' + asc + '|\n';
  }
  return out;
}

self.onmessage = (e) => {
  const m = e.data || {};
  try {
    switch (m.cmd) {
      case 'init': {
        if (running) { running = false; }
        instr = 0; serialQ = []; logQ = []; rawQ = [];
        if (m.vdState) vdisk.importState(m.vdState);   // replay после «Сброс» (новый worker)
        const fd = new Uint8Array(m.fd);
        if (self.Ovmf && self.Ovmf.looksLike(fd)) {
          fwKind = 'ovmf';
          eng = new self.Ovmf.OvmfEngine({
            fd, jit: true,
            rawOut: (b) => { rawQ.push(b); if (rawQ.length >= 4096) flush(); },
            getDisk: () => vdisk.image(), diskReadOnly: vdisk.ro
          });
          modsMon = null;                       // карта модулей — только для PeiEngine
          eng.boot();                           // гость ещё не выполняется: только SEC entry
          if (eng.gop) {                        // std VGA (vga.js): GOP-кадр в canvas
            eng.gop.onMode = (w, h) => { send({ ev: 'fbmode', w, h }); wantFb = true; maybeFb(true); };
          }
          wantFb = false; lastFb = 0;
          flush();
          send({ ev: 'boot', ok: true, fw: 'ovmf', rip: hx(eng.entry) });
          break;
        }
        fwKind = 'emupkg';
        eng = new self.Pei.PeiEngine({
          fvImage: fd,
          fastDecompress: m.fastDecompress !== false,
          getDisk: () => vdisk.image(), diskReadOnly: vdisk.ro,
          log: (s) => { logQ.push(String(s)); if (logQ.length >= 64) flush(); },
          serial: (s) => { serialQ.push(String(s)); if (serialQ.length >= 64) flush(); }
        });
        modsMon = self.Mods ? new self.Mods.ModuleMonitor(eng) : null;   // до boot(): ловим строки PEI
        eng.boot();
        if (eng.gop) {
          eng.gop.onMode = (w, h) => { send({ ev: 'fbmode', w, h }); wantFb = true; maybeFb(true); };
        }
        wantFb = false; lastFb = 0;
        if (m.nvBytes && m.nvBytes.length && eng.fdBase !== undefined)
          eng.mem.writeBytes(eng.fdBase + NV_OFF, new Uint8Array(m.nvBytes));
        flush();
        send({ ev: 'boot', ok: true, fw: 'emupkg', rip: hx(eng.cpu.rip) });
        break;
      }
      case 'run':
        if (eng && !running) { running = true; send({ ev: 'state', state: 'running' }); stats(true); loop(); }
        break;
      case 'pause':
        if (running) { running = false; flush(); send({ ev: 'state', state: 'paused' }); stats(true); }
        break;
      case 'step':
        if (eng && !running) {
          const r = fwKind === 'ovmf' ? eng.runChunk(m.n || chunk) : eng.cpu.run(m.n || chunk);
          instr += r.count;
          if (fwKind !== 'ovmf') try { eng.pumpCallbacks(); } catch (e2) {
            send({ ev: 'state', state: 'fault', reason: 'cb-fault', error: String((e2 && e2.message) || e2).slice(0, 300) });
          }
          flush(); maybeFb(true);
          if (r.reason !== 'count') send({ ev: 'state', state: 'stopped', reason: String(r.reason), rip: hx(r.rip), error: r.error && String(r.error.message || '').slice(0, 300) });
          stats(true);
        }
        break;
      case 'key':
        if (eng && fwKind === 'ovmf') {
          // клавиша UI -> ANSI-байты в RX FIFO 16550 (ConIn = TerminalDxe)
          const seq = self.Ovmf.keyToAnsi({ scan: m.scan | 0, unicode: m.unicode | 0 });
          for (const b of seq) eng.uart.rx.push(b);
          // «нажатие любой клавиши» будит машину, остановленную по hlt-idle
          if (!running && eng.done && eng.stopReason === 'hlt-idle') {
            eng.done = false; eng.stopReason = null;
            running = true; send({ ev: 'state', state: 'running' }); stats(true); loop();
          }
        } else if (eng && eng.gop) {
          eng.gop.pushKey(m.scan | 0, m.unicode | 0, m.shift | 0, m.toggle | 0);
          // в паузе тоже доставляем MakeCallback (как WinHost: поток окна не ждёт запуска)
          if (!running) eng.pumpCallbacks();
        }
        break;
      case 'mouse':
        if (eng && eng.gop) {
          eng.gop.pushPointer(m.dx | 0, m.dy | 0, m.dz | 0,
            m.left !== undefined, !!m.left, m.right !== undefined, !!m.right);
          // в паузе тоже доставляем события (как с клавишами: WinHost не ждёт «запуска»)
          if (!running) eng.pumpCallbacks();
        }
        break;
      case 'fbReq':
        maybeFb(true);
        break;
      case 'regs':
        if (eng) send({ ev: 'regs', id: m.id, snapshot: regsSnap() });
        break;
      case 'code':
        if (eng) send({ ev: 'code', id: m.id, snapshot: codeSnap() });
        break;
      case 'hex':
        if (eng) send({ ev: 'hex', id: m.id, text: hexdumpText(Number(m.addr), Math.min(4096, m.len || 256)) });
        break;
      case 'nvGet': {
        // NV-область есть только у EmulatorPkg (OVMF хранит переменные в SMM-флэше, не эмулируется)
        const b = (eng && eng.fdBase !== undefined)
          ? eng.mem.readBytes(eng.fdBase + NV_OFF, NV_SIZE) : new Uint8Array(NV_SIZE);
        send({ ev: 'nv', id: m.id, bytes: b }, [b.buffer]);
        break;
      }
      case 'mods':
        if (eng) send({ ev: 'mods', id: m.id, snap: modsMon ? modsMon.snapshot()
          : { phase: fwKind === 'ovmf' ? 'OVMF (DXE)' : '?', modules: [], protocols: [],
              stats: { install: 0, multi: 0 }, bsAttached: false } });
        break;
      case 'vdInfo':
        send(diskSnap(m.id));
        break;
      case 'vdAddFile':
        send(Object.assign({ ev: 'diskResult' }, vdisk.addFile(m.name, m.bytes)));
        send(diskSnap());
        break;
      case 'vdRemoveFile':
        send(Object.assign({ ev: 'diskResult' }, vdisk.removeFile(m.name)));
        send(diskSnap());
        break;
      case 'vdLoadRaw':
        send(Object.assign({ ev: 'diskResult' }, vdisk.loadRaw(m.name, m.bytes)));
        send(diskSnap());
        break;
      case 'vdClear':
        send(Object.assign({ ev: 'diskResult' }, vdisk.clear()));
        send(diskSnap());
        break;
      case 'vdRo':                                  // read-only: эффект со следующего init (Reset)
        vdisk.setRo(m.value);
        send(diskSnap());
        break;
      case 'vdGet': {                               // содержимое файла FAT — на хост (download)
        const b = vdisk.readFile(m.name);
        if (!b) { send({ ev: 'diskFile', id: m.id, name: String(m.name), error: 'file not found' }); break; }
        send({ ev: 'diskFile', id: m.id, name: String(m.name), bytes: b }, [b.buffer]);
        break;
      }
      case 'vdImage': {                             // весь образ диска — на хост (download)
        const im = vdisk.imageCopy();
        if (!im) { send({ ev: 'diskImage', id: m.id, error: 'no disk' }); break; }
        send({ ev: 'diskImage', id: m.id, name: im.name, bytes: im.bytes }, [im.bytes.buffer]);
        break;
      }
    }
  } catch (err) {
    send({ ev: 'error', cmd: m.cmd, error: String((err && err.message) || err),
           stack: err && err.stack ? String(err.stack).split('\n').slice(0, 4).join(' | ') : '' });
  }
};
