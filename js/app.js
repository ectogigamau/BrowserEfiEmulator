/* js/app.js — UI-слой (главный поток): загрузка FD, вкладки, управление.
 * Эмуляция выполняется в Web Worker (js/emu-worker.js), чтобы Task эмуляции и
 * Paint не сериализовались в одном потоке. Если Worker недоступен (file://),
 * используется fallback — движок в основном потоке чанками по ~50 мс.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const MAX_LINES = 5000;          // максимум строк в панели (чтобы не раздувать DOM)
  const NV_OFF = window.Nv.NV_FD_OFFSET, NV_SIZE = window.Nv.NV_SIZE;

  /* Единый файл (собирается BrowserUefiEmulator/build-single.js): все скрипты и образ
   * прошивки внутри страницы. Рядом нет ни js/emu-worker.js, ни сервера, поэтому
   * такой билд всегда эмулирует в основном потоке, а FD по умолчанию берётся из
   * встроенного сжатого образа (<script id="builtinfd">, base64+zlib). В обычной
   * сборке (index.html + js/) элемента нет — поведение прежнее. */
  const SINGLE = window.__EMU_SINGLE__ === true;
  const BUILTIN_FD = document.getElementById('builtinfd');
  const BUILTIN_NAME = BUILTIN_FD ? (BUILTIN_FD.getAttribute('data-name') || 'built-in.fd') : '';

  const nv = new window.Nv.NvStore();

  let backend = null;              // WorkerBackend | InlineBackend
  let fdBytes = null;              // ArrayBuffer FD (главному потоку не отдаём — шлём копии)
  let firmwareUserChosen = false;  // хост сам открыл .fd — встроенный образ уже не нужен
  let autoStartPending = false;    // дать ход прошивке, как только boot() подтвердит SEC
  let instrShown = 0, lastInstr = 0, lastTime = 0;
  let isRunning = false;
  /* текущая VM хотя бы раз выходила на исполнение: гость уже смонтировал том,
   * и его кэши (virtio-blk/FatPkg) устарели для последующих вставок на Disk */
  let vmStarted = false;
  let reqSeq = 1;
  /* Виртуальный диск (вкладка «Disk»): общий класс js/vdisk.js для обоих движков.
   * hostDisk — содержимое, которое вставил хост (файлы в FAT32 или raw-образ
   * .iso/.img). В inline-режиме это и есть носитель движка (гость пишет прямо в
   * него). В worker-режиме настоящий носитель живёт в воркере — он обслуживает
   * записи гостя и присылает снимки; hostDisk остаётся состоянием для нового
   * воркера после «Сброс» (init.vdState), т.к. воркер пересоздаётся. */
  const hostDisk = window.VDisk ? new window.VDisk() : null;
  /* opts движка: носитель — геттером (FatDisk при росте меняет .bytes, геттер
   * читается при каждом обращении гостя) + read-only для гостя */
  const diskOpts = () => (hostDisk
    ? { getDisk: () => hostDisk.image(), diskReadOnly: hostDisk.ro } : {});
  let fwKind = null;               // 'emupkg' (PeiEngine) | 'ovmf' (OvmfEngine) — из события boot
  let term = null;                 // ANSI-терминал консоли OVMF (js/term.js), null = линейная консоль

  const hx = (n) => { try { return '0x' + BigInt(n).toString(16).toUpperCase(); } catch (e) { return String(n); } };

  const fmtSize = (n) => n >= 1048576 ? (n / 1048576).toFixed(2) + ' MiB'
    : n >= 1024 ? (n / 1024).toFixed(1) + ' KiB' : n + ' B';

  /* сохранить байты носителя/файла на компьютер хоста (download) */
  function saveToHost(name, bytes, error) {
    if (error || !bytes) { noteLn('disk: download ' + (name || '') + ' — ' + (error || 'no data'), 'bad'); return; }
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([bytes]));
    a.download = name || 'disk.bin';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }

  /* ------------------------------ панели ------------------------------ */
  function trimPane(el) {
    while (el.childElementCount > MAX_LINES) el.removeChild(el.firstElementChild);
  }
  /* Скролл-контейнер — внешний .tabpage (overflow:auto), не сам .pane.
   * Автоскролл «прилип к низу»: по умолчанию включён (видна последняя
   * строчка); если пользователь ушёл вверх читать историю — не мешаем,
   * возврат к низу снова включает прилипание. */
  const scroller = (el) => (el.closest && el.closest('.tabpage')) || el;
  const stick = new WeakMap();
  function onPaneScroll(e) {
    const sp = e.currentTarget;
    stick.set(sp, sp.scrollHeight - sp.scrollTop - sp.clientHeight < 40);
  }
  function scrollBottom(el, force) {
    const sp = scroller(el);
    if (force || stick.get(sp) !== false) { sp.scrollTop = sp.scrollHeight; stick.set(sp, true); }
  }
  function appendLines(el, texts, cls) {
    const frag = document.createDocumentFragment();
    for (const t of texts) {
      const d = document.createElement('div');
      if (cls) d.className = cls;
      d.textContent = t;
      frag.appendChild(d);
    }
    el.appendChild(frag);
    trimPane(el);
    scrollBottom(el);
  }
  function appendLine(el, text, cls) { appendLines(el, [text], cls); }
  const engLn = (s) => appendLine($('englog'), s, 'ln');
  const noteLn = (s, cls) => appendLine($('notes'), s, cls ? 'ln ' + cls : 'ln');
  /* Исходная подсказка вкладки Registers: её затирает renderCode, при очистке
   * возвращаем именно её, а не пустоту. */
  const CODE_HINT = $('codeloc') ? $('codeloc').textContent : '';

  /* Снимает прежний бэкенд (Worker / движок в основном потоке) и кнопки,
   * относящиеся к его VM. Обязательно до очистки панелей: сообщения, которые
   * воркер успел поставить в очередь до terminate(), иначе долетают уже до
   * чистых панелей — старый «Paused» перечёркивает статус новой VM, куски
   * прежнего лога возвращаются в serial/englog. */
  function retireBackend() {
    if (backend) { backend.dispose(); backend = null; }
    isRunning = false;
    vmStarted = false;
    $('btnpause').disabled = true; $('btnstep').disabled = true;
  }

  /* Очистка всего, что накопила текущая VM: консоль (ANSI-терминал или линейная
   * панель), лог движка, notes, hexdump, список модулей, фаза, регистры с
   * дизассемблером и кадр GOP. Нужна при загрузке новой прошивки (Open/drop) и
   * при «Сброс»: вывод прежней VM вися рядом с новой, он выглядит как её вывод.
   * Виртуальный диск (вкладка «Disk») не трогается — он переживает смену FD.
   * Между clearVmOutput() и makeBackend() нет await, поэтому отставленный
   * воркер не может вставить своё сообщение в уже очищенные панели. */
  function clearVmOutput(why) {
    retireBackend();
    if (term) term.reset(); else $('serial').innerHTML = '';
    $('englog').innerHTML = ''; $('notes').innerHTML = '';
    $('hex').textContent = ''; $('modslist').innerHTML = '';
    $('rip').textContent = '—'; $('instr').textContent = '0'; $('rate').textContent = '—';
    $('phase').textContent = '—';
    $('codeloc').textContent = CODE_HINT; $('codeview').textContent = '';
    const cv = $('screen');
    cv.getContext('2d').clearRect(0, 0, cv.width, cv.height);
    fbFrames = 0;
    if (why) setStatus(why, 'warn');   // чтобы прежний статус не висел, пока VM пересобирается
  }

  /* ------------------------------ статус ------------------------------ */
  function setStatus(text, cls) { $('status').textContent = text; $('status').className = cls || ''; }
  function setPhase(p) { if (p) $('phase').textContent = p; }
  function guessPhase(line) {
    if (/SEC Has Started/.test(line)) setPhase('SEC');
    else if (/PEI_CORE START|Loading PEIM 9B3ADA4F|End Of PEI/.test(line)) setPhase('PEI');
    else if (/DXE IPL Entry/.test(line)) setPhase('DXE IPL');
    else if (/DxeCore\.efi|Build MemoryMap|Memory Type Information/.test(line)) setPhase('DXE');
    else if (/BDS:|BdsDxe|BOOT_MANAGER/.test(line)) setPhase('BDS');
  }

  function onSerial(lines) {
    const el = $('serial');
    const frag = document.createDocumentFragment();
    for (const s of lines) {
      guessPhase(s);
      const d = document.createElement('div');
      d.className = 'ln';
      d.textContent = s;
      frag.appendChild(d);
    }
    el.appendChild(frag);
    trimPane(el);
    scrollBottom(el);
  }

  function onStats(s) {
    if (typeof s.instr === 'number') {
      instrShown = s.instr;
      $('instr').textContent = instrShown.toLocaleString('en-US');
      const now = performance.now();
      if (!lastTime) { lastInstr = instrShown; lastTime = now; }
      else if (now - lastTime > 400) {
        const ips = (instrShown - lastInstr) / (now - lastTime) * 1000;
        $('rate').textContent = Math.round(ips).toLocaleString('en-US') + ' instr/s';
        lastInstr = instrShown; lastTime = now;
      }
    }
    if (s.rip) $('rip').textContent = String(s.rip).toUpperCase();
    if (typeof s.post === 'number') $('post').textContent = '0x' + s.post.toString(16).padStart(2, '0');
  }

  function onState(st) {
    isRunning = st.state === 'running';
    if (isRunning) vmStarted = true;
    $('btnstart').disabled = !backend || isRunning;
    $('btnpause').disabled = !isRunning;
    $('btnstep').disabled = !backend || isRunning;
    const kind = backend && backend.kind === 'worker' ? 'worker' : 'main thread';
    switch (st.state) {
      case 'running': setStatus('Running… (' + kind + ')', 'ok'); break;
      case 'paused': setStatus('Paused (' + kind + ')', 'warn'); break;
      case 'stopped':
        if (st.reason === 'hlt-idle')
          setStatus('Idle — CPU halted with no timer pending; press Start or a key', 'warn');
        else
          setStatus('Stopped: ' + (st.reason || '?') + (st.error ? ' — ' + st.error : ''), 'bad');
        nvSaveNow();
        break;
      case 'fault':
        setStatus('Exception: ' + (st.error || st.reason || '?'), 'bad');
        if (st.stack) engLn('EXC ' + st.stack);
        nvSaveNow();
        break;
    }
  }

  /* ------------------------------ NV ------------------------------ */
  const nvOn = () => $('nvsave');
  /* NV есть только у EmulatorPkg; для OVMF не сохраняем (иначе занулили бы снимок) */
  function nvSaveNow() { if (backend && fwKind !== 'ovmf' && nvOn().checked) backend.nvGet(); }

  /* ------------------------- ANSI-терминал (консоль OVMF) -------------------------
   * Для OVMF панель #serial превращается в экран 80×25: прошивка печатает ANSI
   * в UART (GOP нет). Линейная консоль PeiEngine при этом не используется. */
  function ensureTerm() {
    if (term) return term;
    const el = $('serial');
    el.textContent = '';
    el.classList.add('term');
    el.tabIndex = 0;
    if (!el._kbd) {
      el._kbd = true;
      el.addEventListener('mousedown', () => el.focus());
      el.addEventListener('keydown', (e) => { if (fwKind === 'ovmf') sendEfiKey(e); });
    }
    term = new window.Term.Terminal(el, { cols: 80, rows: 25, maxScroll: 1200 });
    const h2 = el.parentElement && el.parentElement.querySelector('h2');
    if (h2) h2.textContent = 'Console — ANSI terminal 80×25 (OVMF over UART) — click it and type';
    el.focus();
    return term;
  }
  function killTerm() {
    term = null;
    const el = $('serial');
    el.classList.remove('term');
    el.tabIndex = -1;
    el.textContent = '';
    const h2 = el.parentElement && el.parentElement.querySelector('h2');
    if (h2) h2.textContent = 'Console (serial)';
  }

  /* клавиша -> EFI scan/unicode -> бэкенд (общий для GOP-экрана и терминала) */
  function sendEfiKey(e) {
    if (!backend || e.metaKey) return;
    const scan = EFI_SCAN[e.key] || 0;
    const uni = e.key.length === 1 ? e.key.charCodeAt(0) : (EFI_SPECIAL_UNICODE[e.key] || 0);
    if (!scan && !uni) return;
    if (e.ctrlKey && !scan) return;                 // браузерные Ctrl-сочетания не перехватываем
    if (!(e.key === 'F5' || e.key === 'F12')) e.preventDefault();
    const st = efiKeyStates(e);
    backend.key({ scan, unicode: uni, shift: st.shift, toggle: st.toggle });
  }

  /* ------------------------------ общие события бэкенда ------------------------------ */
  const H = {
    boot: (b) => {
      fwKind = b.ok ? (b.fw || 'emupkg') : null;
      if (b.ok) {
        $('btnstart').disabled = false;
        $('btnpause').disabled = true;
        $('btnreset').disabled = false;   // VM существует — сброс доступен всегда
        if (fwKind === 'ovmf') {
          ensureTerm();
          setPhase('OVMF');
          setStatus('OVMF loaded (SEC entry ' + b.rip + '; ' +
            (backend && backend.kind === 'worker' ? 'Web Worker' : 'main thread') + ')', 'ok');
          $('screeninfo').textContent =
            'PCI VGA (QEMU std) — GOP frame appears when QemuVideoDxe starts; ' +
            'the firmware console is also in the terminal below (click it and press a key)';
          noteLn('OVMF: console is ANSI over UART (terminal below) + GOP over emulated PCI VGA. ' +
                 'NV variables are not emulated. ' +
                 'Disk = virtio-blk (PCI 00:03.0) with the FAT32 image from the Disk tab; ' +
                 'visible as fs0: after Reset. Files inserted while OVMF runs ' +
                 '(including a .efi drop) appear only after ⟲ Reset — then run it: fs0:\\name.efi', 'warn');
        } else {
          killTerm();
          setStatus('Loaded (SEC ready to run; ' +
            (backend && backend.kind === 'worker' ? 'Web Worker' : 'main thread') + ')', 'ok');
          if (nvOn().checked && nv.savedSize())
            noteLn('NV will be restored from localStorage (' + nv.savedSize().toLocaleString('en-US') + ' B)', 'ok');
        }
        /* встроенная прошивка единого файла идёт сама: SEC собран — и запускаем.
         * Inline-бэкенд вызывает boot() внутри своей сборки, когда makeBackend()
         * ещё не присвоил backend, поэтому ход отдаём следующему тика event loop. */
        if (autoStartPending) {
          autoStartPending = false;
          setTimeout(() => { if (backend) backend.run(); }, 0);
        }
      } else {
        setStatus('Load error: ' + String(b.error || '').slice(0, 200), 'bad');
        if (b.stack) engLn('BOOT EXC ' + b.stack);
      }
    },
    serial: onSerial,
    serialraw: (bytes) => { ensureTerm().write(bytes); },
    log: (lines) => appendLines($('englog'), lines, 'ln'),
    stats: onStats,
    state: onState,
    regs: (snap) => renderRegs(snap),
    code: (snap) => renderCode(snap),
    hex: (text) => { $('hex').textContent = text; },
    nv: (bytes) => { if (nvOn().checked) nv.saveBytes(bytes); },
    mods: (snap) => renderMods(snap),
    diskList: (m) => renderDisk(m),
    diskResult: (r) => {
      if (!r || r.quiet) return;   // quiet — команда без пользовательского итога (vdRo)
      if (r.ok) {
        noteLn('disk: ' + (r.cleared ? 'cleared' : r.name +
               (r.size !== undefined ? ' (' + fmtSize(r.size) + ')' : '')) + ' — OK' +
               (r.grew ? ' — the image grew to ' + fmtSize(r.grew) + ' (guest needs Reset)' : ''), 'ok');
        /* гость монтирует том один раз (FatPkg фиксирует MediaId при OpenVolume,
         * переподключение map -u/map -r состояние FatPkg не сбрасывает, команды
         * disconnect в OVMF-shell нет), поэтому новые файлы видны только после
         * перезагрузки прошивки */
        if (!r.cleared && vmStarted) {
          const isEfi = /\.efi$/i.test(r.name || '');
          noteLn(fwKind === 'ovmf'
            ? 'disk: OVMF enumerated virtio-blk and mounted fs0: once at boot — "' + r.name +
              '" appears only after ⟲ Reset' +
              (isEfi ? ' — then run it in the EFI shell: fs0:\\' + r.name : '')
            : 'disk: the guest mounted this volume already — press ⟲ Reset to see the change ' +
              '(a running FatPkg keeps its own view of the directory)', 'warn');
        }
      } else noteLn('disk: ' + (r.name || '') + ' — error: ' + (r.error || '?'), 'bad');
    },
    diskFile: (f) => saveToHost(f.name, f.bytes, f.error),
    diskImage: (f) => saveToHost(f.name, f.bytes, f.error),
    fb: (m) => drawFrame(m.w, m.h, m.buf),
    fbmode: (m) => noteLn('GOP: window ' + m.w + '×' + m.h, 'ok')
  };

  /* ------------------------------ экран (GOP) ------------------------------ */
  let fbFrames = 0;
  function drawFrame(w, h, buf) {
    const c = $('screen');
    if (!c || !buf) return;
    if (c.width !== w || c.height !== h) { c.width = w; c.height = h; }
    c.getContext('2d').putImageData(new ImageData(buf, w, h), 0, 0);
    fbFrames++;
    $('screeninfo').textContent =
      'GOP ' + w + '×' + h + ' · frames: ' + fbFrames +
      ' · click the screen to grab the keyboard; mouse sends relative motion';
  }

  /* маппинг клавиш: коды сканирования EFI (MdePkg SimpleTextIn.h: SCAN_F1=0x0B…F10=0x14,
   * SCAN_F11=0x15, SCAN_F12=0x16, SCAN_ESC=0x17) */
  const EFI_SCAN = {
    Escape: 0x17,
    F1: 0x0B, F2: 0x0C, F3: 0x0D, F4: 0x0E, F5: 0x0F, F6: 0x10,
    F7: 0x11, F8: 0x12, F9: 0x13, F10: 0x14, F11: 0x15, F12: 0x16,
    ArrowUp: 0x01, ArrowDown: 0x02, ArrowRight: 0x03, ArrowLeft: 0x04,
    Home: 0x05, End: 0x06, Insert: 0x07, Delete: 0x08,
    PageUp: 0x09, PageDown: 0x0A
  };
  const EFI_SPECIAL_UNICODE = { Enter: 0x0D, Tab: 0x09, Backspace: 0x08 };

  /* EFI_KEY_STATE по WinGopInput.c:InitializeKeyState (173-233):
   * KeyShiftState = EFI_SHIFT_STATE_VALID | shift/ctrl/alt (+sysrq);
   * KeyToggleState (u8) = EFI_TOGGLE_STATE_VALID | SCROLL|NUM|CAPS. */
  function efiKeyStates(e) {
    const ms = (k) => e.getModifierState && e.getModifierState(k);
    let s = 0x80000000;                                   // EFI_SHIFT_STATE_VALID
    if (e.shiftKey) s |= (e.code === 'ShiftRight') ? 0x02 : 0x01;
    if (e.ctrlKey) s |= (e.code === 'ControlRight') ? 0x08 : 0x04;
    if (ms('AltGraph')) s |= 0x20;                        // правый Alt (AltGraph)
    else if (e.altKey) s |= 0x10;
    if (ms('PrintScreen')) s |= 0x200;                    // EFI_SYS_REQ_PRESSED
    let t = 0x80;                                         // EFI_TOGGLE_STATE_VALID
    if (ms('ScrollLock')) t |= 0x01;
    if (ms('NumLock')) t |= 0x02;
    if (ms('CapsLock')) t |= 0x04;
    return { shift: s >>> 0, toggle: t };
  }

  function bindScreenInput() {
    const c = $('screen');
    if (!c) return;
    c.addEventListener('mousedown', () => c.focus());

    c.addEventListener('keydown', sendEfiKey);

    /* мышь: относительные смещения (как WM_MOUSEMOVE у WinHost); пиксели
     * экрана переводятся в пиксели гостя по масштапу картинки (курсор
     * следует за рукой 1:1 на экране), дробные — в аккумулятор */
    let lastX = null, lastY = null, fracX = 0, fracY = 0;
    c.addEventListener('mousemove', (e) => {
      if (!backend) return;
      const r = c.getBoundingClientRect();
      let dx = lastX === null ? 0 : (e.clientX - lastX), dy = lastY === null ? 0 : (e.clientY - lastY);
      lastX = e.clientX; lastY = e.clientY;
      const k = c.width / Math.max(1, r.width), k2 = c.height / Math.max(1, r.height);
      const scale = Math.min(k, k2);   // object-fit:contain — единный масштаб картинки
      fracX += dx * scale; fracY += dy * scale;
      const idx = Math.trunc(fracX), idy = Math.trunc(fracY);
      fracX -= idx; fracY -= idy;
      if (idx || idy) backend.mouse({ dx: idx, dy: idy });
    });
    c.addEventListener('mouseleave', () => { lastX = lastY = null; });
    const btn = (e, press) => {
      if (!backend) return;
      const m = {};
      if (e.button === 0) m.left = press;
      else if (e.button === 2) m.right = press;
      else return;
      backend.mouse(m);
    };
    c.addEventListener('mousedown', (e) => { e.preventDefault(); btn(e, true); });
    c.addEventListener('mouseup', (e) => btn(e, false));
    c.addEventListener('contextmenu', (e) => e.preventDefault());
    c.addEventListener('wheel', (e) => {
      if (!backend) return;
      e.preventDefault();
      const dz = e.deltaY > 0 ? -1 : (e.deltaY < 0 ? 1 : 0);
      if (dz) backend.mouse({ dz });
    }, { passive: false });
  }

  /* ==================== виртуальный диск: команды и снимок ====================
   * Один набор команд для обоих движков и обоих бэкендов:
   *   worker — носитель владеет воркер, он же отвечает diskResult + diskList;
   *            hostDisk (главный поток) только зеркало для init.vdState нового
   *            воркера после «Сброс»;
   *   inline — hostDisk и есть носитель движка, команды исполняет applyVd.
   * Команды: vdAddFile{name,bytes} vdRemoveFile{name} vdLoadRaw{name,bytes}
   *          vdClear vdRo{value} vdInfo vdGet{name} vdImage{id}. */
  function applyVd(cmd, extra, bytes) {
    if (!hostDisk) return { ok: false, name: extra.name || '', error: 'disk support not loaded (js/vdisk.js)' };
    switch (cmd) {
      case 'vdAddFile': return hostDisk.addFile(extra.name, bytes);
      case 'vdRemoveFile': return hostDisk.removeFile(extra.name);
      case 'vdLoadRaw': return hostDisk.loadRaw(extra.name, bytes);
      case 'vdClear': return hostDisk.clear();
      case 'vdRo': hostDisk.setRo(extra.value); return { ok: true, name: '', quiet: true };
      case 'vdGet': {
        const b = hostDisk.readFile(extra.name);
        H.diskFile(b ? { name: String(extra.name), bytes: b.slice() }
                     : { name: String(extra.name), error: 'file not found' });
        return null;
      }
      case 'vdImage': {
        const im = hostDisk.imageCopy();
        H.diskImage(im || { error: 'no disk' });
        return null;
      }
      default: return null;
    }
  }
  /* зеркало хоста (worker-режим): hostDisk должен повторять то, что сделал
   * воркер, иначе «Сброс» восстановит другое содержимое */
  function mirrorVd(cmd, extra, bytes) {
    if (!hostDisk) return;
    try {
      if (cmd === 'vdAddFile') hostDisk.addFile(extra.name, bytes);
      else if (cmd === 'vdRemoveFile') hostDisk.removeFile(extra.name);
      else if (cmd === 'vdLoadRaw') hostDisk.loadRaw(extra.name, bytes);
      else if (cmd === 'vdClear') hostDisk.clear();
      else if (cmd === 'vdRo') hostDisk.setRo(extra.value);
    } catch (e) { noteLn('disk: mirror ' + cmd + ' failed: ' + String((e && e.message) || e), 'warn'); }
  }

  const Disk = {
    snap() { H.diskList(hostDisk ? hostDisk.snapshot() : { files: [], info: null }); },
    run(cmd, extra, bytes) {
      const r = applyVd(cmd, extra || {}, bytes);
      if (r) H.diskResult(r);
      Disk.snap();
    },
    refresh() { if (backend) backend.vdInfo(); else Disk.snap(); },
    cmd(cmd, extra) {
      if (backend) backend.vdCmd(cmd, extra || {}); else Disk.run(cmd, extra);
    },
    data(cmd, name, bytes) {
      if (backend) backend.vdData(cmd, name, bytes); else Disk.run(cmd, { name }, bytes);
    },
    addFile(name, bytes) { Disk.data('vdAddFile', name, bytes); },
    loadRaw(name, bytes) { Disk.data('vdLoadRaw', name, bytes); },
    removeFile(name) { Disk.cmd('vdRemoveFile', { name }); },
    clear() { Disk.cmd('vdClear', {}); },
    setRo(v) { Disk.cmd('vdRo', { value: !!v }); },
    getFile(name) { Disk.cmd('vdGet', { name }); },
    downloadImage() { Disk.cmd('vdImage', {}); }
  };

  /* ============================ бэкенд: Web Worker ============================ */
  function makeWorkerBackend(fdArrayBuffer, opts) {
    const w = new Worker('js/emu-worker.js');
    /* dead — воркер отправлен в отставку (новая прошивка / Reset). Сообщения,
     * которые он успел поставить в очередь до terminate(), не должны попасть в
     * уже очищенные панели и перечеркнуть статус новой VM. */
    let dead = false;
    const api = {
      kind: 'worker',
      w,
      run: () => w.postMessage({ cmd: 'run' }),
      pause: () => w.postMessage({ cmd: 'pause' }),
      step: (n) => w.postMessage({ cmd: 'step', n }),
      regs: () => w.postMessage({ cmd: 'regs', id: reqSeq++ }),
      code: () => w.postMessage({ cmd: 'code', id: reqSeq++ }),
      hex: (addr, len) => w.postMessage({ cmd: 'hex', id: reqSeq++, addr, len }),
      nvGet: () => w.postMessage({ cmd: 'nvGet', id: reqSeq++ }),
      mods: () => w.postMessage({ cmd: 'mods', id: reqSeq++ }),
      key: (k) => w.postMessage(Object.assign({ cmd: 'key' }, k)),
      mouse: (m) => w.postMessage(Object.assign({ cmd: 'mouse' }, m)),
      fbReq: () => w.postMessage({ cmd: 'fbReq' }),
      /* виртуальный диск: владелец — воркер (js/vdisk.js там же), сюда только
       * команды и снимки */
      vdInfo: () => w.postMessage({ cmd: 'vdInfo', id: reqSeq++ }),
      vdCmd: (cmd, extra) => {
        mirrorVd(cmd, extra || {});
        w.postMessage(Object.assign({ cmd }, extra));
      },
      vdData: (cmd, name, bytes) => {
        mirrorVd(cmd, { name }, bytes);            // hostDisk хранит оригинал
        const c = bytes.slice();                   // во воркер — копия (transfer)
        w.postMessage({ cmd, name, bytes: c }, [c.buffer]);
      },
      dispose: () => { dead = true; w.onmessage = null; w.onerror = null; w.terminate() }
    };
    w.onmessage = (e) => {
      if (dead) return;
      const m = e.data || {};
      switch (m.ev) {
        case 'boot': H.boot(m); break;
        case 'serial': H.serial(m.lines); break;
        case 'serialraw': H.serialraw(m.bytes); break;
        case 'log': H.log(m.lines); break;
        case 'stats': H.stats(m); break;
        case 'state': H.state(m); break;
        case 'regs': H.regs(m.snapshot); break;
        case 'code': H.code(m.snapshot); break;
        case 'hex': H.hex(m.text); break;
        case 'nv': H.nv(new Uint8Array(m.bytes)); break;
        case 'mods': H.mods(m.snap); break;
        case 'diskList': H.diskList(m); break;
        case 'diskResult': H.diskResult(m); break;
        case 'diskFile': H.diskFile(m); break;
        case 'diskImage': H.diskImage(m); break;
        case 'fb': H.fb(m); break;
        case 'fbmode': H.fbmode(m); break;
        case 'error': engLn('WORKER ERR [' + m.cmd + '] ' + m.error + (m.stack ? ' | ' + m.stack : '')); break;
      }
    };
    w.onerror = (e) => { if (!dead) H.state({ state: 'fault', reason: 'worker', error: String((e && e.message) || e) }); };
    const fdCopy = fdArrayBuffer.slice(0);
    const xfer = [fdCopy];
    let nvB = null;
    if (opts.nvBytes && opts.nvBytes.length) { nvB = opts.nvBytes; xfer.push(nvB.buffer); }
    /* vdState — состояние хоста (файлы FAT / raw-образ + read-only): новый
     * воркер получает его до boot(), т.е. до первых инструкций гостя.
     * Buffers копируются structured clone (hostDisk остаётся зеркалом). */
    w.postMessage({ cmd: 'init', fd: fdCopy, fastDecompress: opts.fastDecompress, nvBytes: nvB,
                    vdState: hostDisk ? hostDisk.exportState() : null }, xfer);
    return api;
  }

  /* ========================= бэкенд: основной поток ========================= */
  /* Fallback для file:// (Worker запрещён политикой источника). */
  function makeInlineBackend(fdArrayBuffer, opts) {
    let eng = null, fwKindL = null, running = false, timer = 0, chunk = 60000;
    let instr = 0, mon = null, rawQ = [];
    const rawFlush = () => {
      if (!rawQ.length) return;
      const b = Uint8Array.from(rawQ); rawQ = [];
      H.serialraw(b);
    };
    try {
      const fd = new Uint8Array(fdArrayBuffer.slice(0));
      if (window.Ovmf && window.Ovmf.looksLike(fd)) {
        fwKindL = 'ovmf';
        eng = new window.Ovmf.OvmfEngine(Object.assign({
          fd, jit: true,
          rawOut: (b) => { rawQ.push(b); if (rawQ.length >= 8192) rawFlush(); }
        }, diskOpts()));
        eng.boot();                                   // гость ещё не выполняется
        if (eng.gop) eng.gop.onMode = (w, h) => { H.fbmode({ w, h }); pumpFb(true); };  // std VGA
        rawFlush();
        H.boot({ ok: true, fw: 'ovmf', rip: hx(eng.entry) });
      } else {
        fwKindL = 'emupkg';
        eng = new window.Pei.PeiEngine(Object.assign({
          fvImage: fd,
          fastDecompress: opts.fastDecompress !== false,
          log: (m0) => H.log([String(m0)]),
          serial: (s) => H.serial([String(s)])
        }, diskOpts()));
        if (window.Mods) mon = new window.Mods.ModuleMonitor(eng);   // до boot(): ловим строки PEI
        eng.boot();
        if (eng.gop) eng.gop.onMode = (w, h) => { H.fbmode({ w, h }); pumpFb(true); };
        if (opts.nvBytes && opts.nvBytes.length) eng.mem.writeBytes(eng.fdBase + NV_OFF, opts.nvBytes);
        H.boot({ ok: true, fw: 'emupkg', rip: hx(eng.cpu.rip) });
      }
    } catch (e) {
      H.boot({ ok: false, error: String((e && e.message) || e), stack: e && e.stack ? String(e.stack).split('\n').slice(0, 3).join(' | ') : '' });
    }
    /* кадры: раз в 250 мс, GOP-экран теперь виден всегда (левая панель), dirty сам копит */
    function pumpFb(force) {
      if (!eng || !eng.gop) return;
      const snap = eng.gop.takeSnapshot(!!force);
      if (snap) H.fb({ w: snap.w, h: snap.h, buf: snap.buf });
    }
    const fbTimer = setInterval(() => pumpFb(false), 250);
    function tick() {
      if (!running) return;
      let res;
      const t0 = performance.now();
      try {
        res = fwKindL === 'ovmf' ? eng.runChunk(chunk) : eng.cpu.run(chunk);
      } catch (e) {
        running = false; rawFlush();
        H.state({ state: 'fault', reason: 'exception', error: String((e && e.message) || e).slice(0, 200),
                  stack: e && e.stack ? String(e.stack).split('\n').slice(0, 3).join(' | ') : '' });
        return;
      }
      instr += res.count;
      rawFlush();
      H.stats({ instr, rip: hx(eng.cpu.rip), post: eng.postCode | 0, running: true });
      if (res.reason !== 'count') {
        running = false;
        H.state({ state: 'stopped', reason: String(res.reason), rip: hx(res.rip),
                  error: res.error && res.error.message ? String(res.error.message).slice(0, 300) : '' });
        return;
      }
      const dt = performance.now() - t0;
      chunk = Math.max(10000, Math.min(2000000, Math.round(chunk / Math.max(dt, 1) * 50) || chunk));
      // host->guest: тик таймера и события клавиатуры (аналог потоков WinHost);
      // OvmfEngine доставляет APIC-таймер/HLT сам внутри runChunk
      if (fwKindL !== 'ovmf') try { eng.pumpCallbacks(); } catch (e) {
        running = false;
        H.state({ state: 'fault', reason: 'cb-fault', error: String((e && e.message) || e).slice(0, 200) });
        return;
      }
      timer = setTimeout(tick, 0);
    }
    return {
      kind: 'inline',
      run: () => { if (eng && !running) { running = true; H.state({ state: 'running' }); tick(); } },
      pause: () => { if (running) { running = false; clearTimeout(timer); rawFlush(); H.state({ state: 'paused' }); } },
      step: () => {
        if (!eng || running) return;
        const r = fwKindL === 'ovmf' ? eng.runChunk(chunk) : eng.cpu.run(chunk);
        instr += r.count;
        if (fwKindL !== 'ovmf') try { eng.pumpCallbacks(); } catch (e2) { H.state({ state: 'fault', reason: 'cb-fault', error: String((e2 && e2.message) || e2).slice(0, 200) }); }
        rawFlush();
        H.stats({ instr, rip: hx(eng.cpu.rip), post: eng.postCode | 0, running: false });
        pumpFb(true);
        if (r.reason !== 'count') H.state({ state: 'stopped', reason: String(r.reason), rip: hx(r.rip) });
      },
      regs: () => {
        if (!eng) return;
        const c = eng.cpu, o = {};
        for (const r of ['rip', 'rax', 'rbx', 'rcx', 'rdx', 'rsp', 'rbp', 'rsi', 'rdi',
          'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']) o[r] = hx(c[r]);
        o.flags = Object.assign({}, c.flags || {});
        H.regs(o);
      },
      code: () => {
        if (!eng || !window.Dis) return;
        const rip = Number(eng.cpu.rip);
        const rd = (a) => { try { return eng.mem.readU8(a) | 0; } catch (e) { return -1; } };
        const at = mon ? (a) => { const mo = mon.moduleAt(a);
          return mo ? { name: mo.name, base: mo.base, entry: mo.entry } : null; } : null;
        H.code(window.Dis.context(rd, rip, at));
      },
      hex: (addr, len) => {
        if (!eng) return;
        let out = '';
        for (let o = 0; o < Math.min(4096, len || 256); o += 16) {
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
        H.hex(out);
      },
      nvGet: () => {
        if (eng && fwKindL !== 'ovmf') { try { H.nv(eng.mem.readBytes(eng.fdBase + NV_OFF, NV_SIZE)); } catch (e) {} }
      },
      mods: () => {
        if (eng) H.mods(mon ? mon.snapshot()
          : { phase: fwKindL === 'ovmf' ? 'OVMF (DXE)' : '?', modules: [], protocols: [],
              stats: { install: 0, multi: 0 }, bsAttached: false });
      },
      key: (k) => {
        if (eng && fwKindL === 'ovmf') {
          const seq = window.Ovmf.keyToAnsi({ scan: k.scan | 0, unicode: k.unicode | 0 });
          for (const b of seq) eng.uart.rx.push(b);
          // «нажатие любой клавиши» будит машину, остановленную по hlt-idle
          if (!running && eng.done && eng.stopReason === 'hlt-idle') {
            eng.done = false; eng.stopReason = null;
            running = true; H.state({ state: 'running' }); tick();
          }
        } else if (eng && eng.gop) {
          eng.gop.pushKey(k.scan | 0, k.unicode | 0, k.shift | 0, k.toggle | 0);
          if (!running) eng.pumpCallbacks();
        }
      },
      mouse: (m) => {
        if (eng && eng.gop) {
          eng.gop.pushPointer(m.dx | 0, m.dy | 0, m.dz | 0,
            m.left !== undefined, !!m.left, m.right !== undefined, !!m.right);
          if (!running) eng.pumpCallbacks();             // событие будит движок между тиками
        }
      },
      fbReq: () => pumpFb(true),
      /* диск: носитель — hostDisk главного потока (тот же класс, что у worker) */
      vdInfo: () => Disk.snap(),
      vdCmd: (cmd, extra) => Disk.run(cmd, extra),
      vdData: (cmd, name, bytes) => Disk.run(cmd, { name }, bytes),
      dispose: () => { running = false; clearTimeout(timer); clearInterval(fbTimer); eng = null; }
    };
  }

  /* ------------------------------ запуск движка ------------------------------ */
  function makeBackend() {
    if (!fdBytes) return;
    retireBackend();                      // прежний VM-бэкенд больше не говорит с UI
    instrShown = 0; lastInstr = 0; lastTime = 0;
    $('instr').textContent = '0'; $('rate').textContent = '—';
    setPhase(null);
    const opts = {
      fastDecompress: $('fastdecomp') ? $('fastdecomp').checked !== false : true,
      nvBytes: nvOn().checked ? nv.loadBytes() : null
    };
    /* Worker — это отдельный файл, в единой сборке его рядом нет (blob-воркер из
     * file:// браузеры блокируют), поэтому единый файл эмулирует на главном потоке */
    const canWorker = !SINGLE && /^https?:$/.test(location.protocol) && typeof Worker !== 'undefined';
    if (canWorker) {
      try {
        backend = makeWorkerBackend(fdBytes, opts);   // init.vdState = содержимое hostDisk
        Disk.refresh();
        return;
      } catch (e) { noteLn('Worker unavailable: ' + e.message + ' — running on the main thread', 'warn'); }
    } else {
      noteLn(SINGLE
        ? 'Single-file build: emulating on the main thread (a Web Worker needs its own script file); ' +
          'serve BrowserUefiEmulator/ with "node BrowserUefiEmulator/serve.js" and open index.html to get worker speed'
        : 'Worker unavailable (' + location.protocol + ') — emulating on the main thread; ' +
          'serve the folder with "node BrowserUefiEmulator/serve.js" to get a Worker', 'warn');
    }
    backend = makeInlineBackend(fdBytes, opts);
    Disk.refresh();
  }

  /* ------------------------------ вкладки ------------------------------ */
  const REGS = ['rip', 'rax', 'rbx', 'rcx', 'rdx', 'rsp', 'rbp', 'rsi', 'rdi',
    'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15'];
  function renderRegs(snap) {
    if (!$('tabregs').classList.contains('active') || !snap) return;
    const tb = $('regs');
    if (!tb.childElementCount) {
      tb.innerHTML = '';
      for (const r of REGS) {
        const tr = document.createElement('tr');
        tr.appendChild(Object.assign(document.createElement('td'), { textContent: r.toUpperCase(), className: 'k' }));
        tr.appendChild(Object.assign(document.createElement('td'), { textContent: '—', className: 'v' }));
        tb.appendChild(tr);
      }
    }
    for (let i = 0; i < REGS.length; i++)
      tb.rows[i].cells[1].textContent = String(snap[REGS[i]] || '—');
    const f = snap.flags || {};
    $('flags').textContent = ['cf', 'pf', 'af', 'zf', 'sf', 'tf', 'if', 'df', 'of']
      .map((k) => k.toUpperCase() + '=' + (f[k] | 0)).join(' ');
  }

  /* код вокруг RIP (вкладка Registers): { loc, rows } из js/disasm.js (бэкенд) */
  function renderCode(snap) {
    if (!$('tabregs').classList.contains('active') || !snap) return;
    $('codeloc').textContent = snap.loc || '';
    const pre = $('codeview');
    pre.innerHTML = '';
    for (const r of snap.rows || []) {
      const d = document.createElement('div');
      d.className = 'cline' + (r.cur ? ' cur' : '');
      d.textContent = r.a.padStart(14) + '   ' + (r.b || '').padEnd(24) + '   ' + r.t;
      pre.appendChild(d);
    }
    const cur = pre.querySelector('.cur');
    if (cur) cur.scrollIntoView({ block: 'nearest' });
  }

  function renderFv(bytes) {
    const el = $('fvtree');
    el.innerHTML = '';
    let res;
    try { res = window.Fv.parseFd(bytes); }
    catch (e) { el.textContent = 'FD parse error: ' + e.message; return; }
    for (const v of res.volumes) {
      const vEl = document.createElement('details');
      const sum = document.createElement('summary');
      sum.textContent = `FV @${hx(v.base !== undefined ? v.base : 0)} guid=${v.fileGuid || v.guid || '?'} size=${(v.size || v.fvLength || 0).toLocaleString('en-US')} files=${(v.files || []).length}`;
      vEl.appendChild(sum);
      for (const f of v.files || []) {
        const fEl = document.createElement('details');
        fEl.className = 'ffs';
        const fs = document.createElement('summary');
        fs.textContent = `${window.Fv.fileTypeName(f.type)}  ${f.guid}  [${window.Fv.getFileState ? f.state : ''}]`;
        fEl.appendChild(fs);
        for (const s of f.sections || []) {
          const d = document.createElement('div');
          d.className = 'sec';
          d.textContent = `${window.Fv.sectionTypeName(s.type)} ${s.size} B @${s.where || ''}`;
          fEl.appendChild(d);
        }
        vEl.appendChild(fEl);
      }
      el.appendChild(vEl);
    }
    for (const n of res.notes || []) noteLn('FV: ' + n, 'warn');
  }

  function doHexdump() {
    if (!backend) { $('hex').textContent = 'Engine not loaded'; return; }
    const addr = parseInt($('hexaddr').value, 16);
    if (!isFinite(addr)) { $('hex').textContent = 'Invalid address'; return; }
    const len = Math.min(4096, parseInt($('hexlen').value, 10) || 256);
    backend.hex(addr, len);
  }

  /* ------------------------------ вкладка «Модули» ------------------------------ */
  const guidLbl = (g) => (window.guidLabel ? window.guidLabel(g) : '');

  function showMemory(addr, len) {
    for (const x of document.querySelectorAll('.tab')) x.classList.remove('active');
    for (const x of document.querySelectorAll('.tabpage')) x.classList.remove('active');
    const t = document.querySelector('.tab[data-tab="mem"]');
    if (t) t.classList.add('active');
    $('tabmem').classList.add('active');
    $('hexaddr').value = '0x' + BigInt(addr).toString(16);
    $('hexlen').value = String(Math.max(64, Math.min(4096, len || 256)));
    doHexdump();
  }

  function kvLine(cls, text) {
    const d = document.createElement('div');
    d.className = cls;
    d.textContent = text;
    return d;
  }
  function protoLine(p) {
    const st = p.out ? 'installs ' + p.in + ', removals ' + p.out : 'installs ' + p.in;
    return kvLine('proto', p.g + '  ' + guidLbl(p.g) + '  (' + st + ')');
  }
  function ppiLine(p) {
    return kvLine('proto', p.g + '  ' + guidLbl(p.g) + '  (Install: ' + p.inst +
                  (p.notify ? ', Notify: ' + p.notify : '') + ')');
  }
  function modRow(m) {
    const d = document.createElement('details');
    const s = document.createElement('summary');
    const bits = ['[' + (m.pseudo ? 'core' : m.phase) + ']', m.name];
    if (m.base) {
      bits.push('base ' + hx(m.base));
      bits.push('size ' + (m.sizeOk ? hx(m.size) : '?'));
      if (m.entry) bits.push('entry ' + hx(m.entry));
    }
    bits.push('protocols: ' + m.protos.filter((p) => p.in > p.out).length + '/' + m.protos.length);
    if (m.ppis.length) bits.push('PPI: ' + m.ppis.length);
    s.appendChild(Object.assign(document.createElement('span'), { textContent: bits.join('  ') }));
    if (m.base) {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = 'Memory';
      b.title = 'Open the memory of this module on the Memory tab';
      b.addEventListener('click', (e) => { e.preventDefault(); e.stopPropagation(); showMemory(m.base, m.sizeOk ? m.size : 256); });
      s.appendChild(b);
    }
    d.appendChild(s);
    const body = document.createElement('div');
    body.className = 'modbody';
    if (m.protos.length) {
      body.appendChild(kvLine('modh', 'EFI protocols (BootServices):'));
      for (const p of m.protos) body.appendChild(protoLine(p));
    }
    if (m.ppis.length) {
      body.appendChild(kvLine('modh', 'PPIs (PEI phase):'));
      for (const p of m.ppis) body.appendChild(ppiLine(p));
    }
    if (!m.protos.length && !m.ppis.length)
      body.appendChild(kvLine('hint', m.pseudo ? '—' : 'no protocols/PPIs installed'));
    d.appendChild(body);
    return d;
  }
  function renderMods(snap) {
    if (!$('tabmods').classList.contains('active') || !snap) return;
    const nMod = snap.modules.filter((m) => !m.pseudo).length;
    const nPpi = snap.modules.reduce((s, m) => s + m.ppis.reduce((t, p) => t + p.inst + p.notify, 0), 0);
    $('modsinfo').textContent =
      'phase ' + (snap.phase || '?') + ' · modules: ' + nMod +
      ' · active protocols: ' + snap.protocols.length +
      ' · PPI events: ' + nPpi +
      ' · InstallProtocol: ' + snap.stats.install + ' (multi: ' + snap.stats.multi + ')' +
      (snap.bsAttached ? ' · gST ' + hx(snap.gST) + ' · BS ' + hx(snap.bs)
                       : ' · BS probes not attached yet (protocol capture starts when DxeCore is entered)');
    const list = $('modslist');
    const open = new Set([...list.querySelectorAll('details')].map((x, i) => x.open ? i : -1));
    list.innerHTML = '';
    for (const m of snap.modules) list.appendChild(modRow(m));
    if (snap.protocols.length) {
      const d = document.createElement('details');
      d.className = 'allprotos';
      const s = document.createElement('summary');
      s.textContent = 'All active protocols (' + snap.protocols.length + ') — GUID → installing module';
      d.appendChild(s);
      for (const p of snap.protocols)
        d.appendChild(kvLine('proto', p.g + '  ' + guidLbl(p.g) + '  ← ' +
          p.providers.map((x) => x.name + (x.n > 1 ? '×' + x.n : '')).join(', ')));
      list.appendChild(d);
    }
    let i = 0;
    for (const el of list.querySelectorAll('details')) { if (open.has(i++)) el.open = true; }
  }

  /* ------------------------------ вкладка «Disk» ------------------------------ */
  function diskBtn(text, title, fn) {
    const b = document.createElement('button');
    b.type = 'button'; b.textContent = text; b.title = title;
    b.addEventListener('click', fn);
    return b;
  }
  /* Строка статуса над списком: что за носитель и как его видит гость. */
  function diskNote(info) {
    if (!info) return 'No disk yet — drag files here (they go into a FAT32 volume) or drop a raw .iso/.img image.';
    const ro = info.ro ? ' · read-only for the guest' : '';
    /* гость читает геометрию/FAT при загрузке: вставленное «на живую» он увидит
     * только после ⟲ Reset (том HostFs у EmulatorPkg — живой, кэшей нет) */
    const stale = vmStarted
      ? (fwKind === 'ovmf'
          ? ' · OVMF is running — insertions apply after ⟲ Reset, then fs0:\\name.efi from the shell'
          : ' · guest is running — FAT volume changes apply after ⟲ Reset (the HostFs volume is live)')
      : '';
    if (info.mode === 'raw')
      return 'Raw image "' + (info.rawName || 'disk.img') + '" · ' + fmtSize(info.capacity) + ro +
        ' · passed to the guest as a disk, block for block' +
        (fwKind === 'ovmf'
          ? ' (virtio-blk). OVMF has UdfDxe: a UDF image mounts as fs0:, a plain ISO9660 one stays raw.'
          : ' (EmuBlockIo). FV_RECOVERY has no UDF/Iso9660 driver, so the image is visible as a raw disk only.') + stale;
    return 'FAT32 volume "EMULATOR" · ' + fmtSize(info.volumeBytes) + ' (image ' + fmtSize(info.capacity) + ')' +
      ' · clusters ' + ((info.clusters || 0) - (info.free || 0)) + '/' + (info.clusters || 0) + ' used' +
      ' · ' + (info.files || 0) + ' file(s)' + ro +
      ' · guest mounts fs0: (PartitionDxe + FatPkg' + (fwKind === 'ovmf' ? ' over virtio-blk' : ' over EmuBlockIo') + ')' + stale;
  }
  /* m: {files, info} — снимок диска от его владельца (worker или hostDisk в inline) */
  function renderDisk(m) {
    if (!$('tabdisk').classList.contains('active')) return;
    m = m || { files: [], info: null };
    const info = m.info;
    $('diskinfo').textContent = diskNote(info);
    const roEl = $('vdro');
    if (roEl) roEl.checked = !!(info && info.ro);
    const list = $('disklist');
    list.innerHTML = '';
    const tbl = document.createElement('table');
    const thead = document.createElement('tr');
    for (const h of ['Name', 'Size', 'Flags', '']) {
      const th = document.createElement('th'); th.textContent = h; thead.appendChild(th);
    }
    tbl.appendChild(thead);
    const rows = info && info.mode === 'raw'
      ? [{ name: info.rawName || 'disk.img', size: info.capacity, raw: true }]
      : info ? m.files.map((f) => ({ name: f.name, size: f.size, attr: f.attr })) : [];
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4; td.className = 'hint';
      td.textContent = 'empty — drag files into the area above';
      tr.appendChild(td); tbl.appendChild(tr);
    }
    for (const f of rows) {
      const tr = document.createElement('tr');
      const n = document.createElement('td'); n.textContent = f.name;
      const s = document.createElement('td'); s.textContent = fmtSize(f.size || 0);
      const t = document.createElement('td'); t.className = 'hint';
      t.textContent = f.raw ? 'raw image' : ((f.attr & 1) ? 'RO' : '—');
      const a = document.createElement('td');
      a.appendChild(diskBtn('Download', f.raw ? 'Save the whole image to the computer'
                                              : 'Save this file to the computer', () => {
        if (f.raw) Disk.downloadImage(); else Disk.getFile(f.name);
      }));
      a.appendChild(document.createTextNode(' '));
      a.appendChild(diskBtn(f.raw ? 'Eject' : 'Remove',
        f.raw ? 'Drop the image (the disk becomes empty)' : 'Remove the file from the disk',
        () => { if (f.raw) Disk.clear(); else Disk.removeFile(f.name); }));
      tr.append(n, s, t, a);
      tbl.appendChild(tr);
    }
    list.appendChild(tbl);
  }
  /* файлы с хоста → FAT32 (имена сохраняет LFN, регистр не меняется);
   * webkitRelativePath (input multiple webkitdirectory / drop папки) даёт
   * путь 'Docs/Notes.txt' — каталоги на томе строятся автоматически */
  async function diskInsertFiles(fileList) {
    const files = [...(fileList || [])];
    if (!files.length) return;
    for (const f of files) {
      const rel = String(f.webkitRelativePath || f.name).replace(/\\/g, '/');
      try { Disk.addFile(rel, new Uint8Array(await f.arrayBuffer())); }
      catch (e) { noteLn('disk: ' + rel + ' — ' + String((e && e.message) || e), 'bad'); }
    }
    if (!backend) noteLn('disk: ' + files.length + ' file(s) staged — they go to the volume when an FD is loaded', 'warn');
  }
  /* образ диска (.iso/.img) → raw-носитель (перекрывает FAT до Eject/Clear) */
  async function diskLoadImage(file) {
    if (!file) return;
    try { Disk.loadRaw(file.name, new Uint8Array(await file.arrayBuffer())); }
    catch (e) { noteLn('disk: image ' + file.name + ' — ' + String((e && e.message) || e), 'bad'); }
  }

  /* ------------------------------ файлы ------------------------------ */
  async function loadFd(file) {
    firmwareUserChosen = true;        // свой FD важнее встроенного
    const buf = await file.arrayBuffer();
    await loadFirmware(buf, file.name);
  }

  /* Единственный путь загрузки FD — и для файла (input/drop), и для встроенного
   * образа. autoStart: дать прошивке ход сразу, как только boot() подтвердит, что
   * SEC собран (встроенный образ стартует сам, пользовательский по-прежнему
   * запускают кнопкой). */
  async function loadFirmware(buf, name, autoStart) {
    /* новая прошивка — новая VM: снимаем прежний бэкенд и затираем его вывод */
    clearVmOutput('Loading ' + name + '…');
    autoStartPending = !!autoStart;
    fdBytes = buf;
    $('filename').textContent = name + ' (' + fdBytes.byteLength.toLocaleString('en-US') + ' B)';
    renderFv(new Uint8Array(fdBytes));
    $('btnstart').disabled = false;
    makeBackend();
  }

  /* ------------------- встроенная прошивка (единый файл) ------------------- */
  function b64ToBytes(s) {
    const bin = atob(s), out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  /* base64+zlib -> ArrayBuffer прошивки. Разворачивается один раз и держится в
   * памяти: Reset и повторные запуски не должны заново лезть в base64. */
  let builtinBuf = null;
  async function builtinFirmware() {
    if (builtinBuf) return builtinBuf;
    if (!BUILTIN_FD) throw new Error('this build has no built-in firmware');
    if (typeof DecompressionStream !== 'function')
      throw new Error('browser has no DecompressionStream (Chrome/Edge 103+, Firefox 113+, Safari 16.4+)');
    const packed = b64ToBytes(BUILTIN_FD.textContent.replace(/\s+/g, ''));
    const stream = new Blob([packed]).stream().pipeThrough(new DecompressionStream('deflate'));
    const buf = await new Response(stream).arrayBuffer();
    const want = Number(BUILTIN_FD.getAttribute('data-raw') || 0);
    if (want && buf.byteLength !== want)
      throw new Error('unpacked ' + buf.byteLength + ' B, expected ' + want + ' B');
    builtinBuf = buf;
    return buf;
  }

  /* Старт по умолчанию: встроенный образ, если хост за это время не открыл свой FD. */
  async function startBuiltIn() {
    setStatus('Unpacking built-in ' + BUILTIN_NAME + '…', 'warn');
    try {
      const buf = await builtinFirmware();
      if (firmwareUserChosen) return;
      await loadFirmware(buf, BUILTIN_NAME, true);
      noteLn('Built-in ' + BUILTIN_NAME + ' is packed into this file (' +
             fmtSize(Number(BUILTIN_FD.getAttribute('data-packed') || 0)) + ' compressed) and boots by ' +
             'default; open another .fd to replace it (reload the page to get the built-in back), ' +
             '⟲ Reset to run it from the beginning.', 'warn');
    } catch (e) {
      const msg = String((e && e.message) || e);
      setStatus('Built-in firmware failed: ' + msg.slice(0, 160), 'bad');
      noteLn('built-in firmware: ' + msg, 'bad');
    }
  }

  /* ------------------------------ кнопки ------------------------------ */
  function bind() {
    bindScreenInput();
    $('file').addEventListener('change', (e) => { if (e.target.files[0]) loadFd(e.target.files[0]); });
    $('btnstart').addEventListener('click', () => { if (backend) backend.run(); });
    $('btnpause').addEventListener('click', () => { if (backend) { backend.pause(); nvSaveNow(); } });
    $('btnstep').addEventListener('click', () => { if (backend) backend.step(); });
    $('btnreset').addEventListener('click', () => {
      if (!fdBytes) return;
      clearVmOutput('Resetting VM…');
      /* полная пересборка VM: новый Worker/движок, FD перечитывается с нуля;
       * диск подключается тем же (в worker-режиме его содержимое передаётся
       * новому воркеру в init.vdState до первых инструкций гостя) */
      makeBackend();
    });
    $('btncleannv').addEventListener('click', () => { nv.clear(); noteLn('NV snapshot removed from localStorage', 'warn'); });
    $('btnhex').addEventListener('click', doHexdump);
    $('fastdecomp').addEventListener('change', () => {
      if (!fdBytes) return;
      clearVmOutput('Rebuilding VM…');   /* движок пересобирается — прошивка пойдёт заново */
      makeBackend();
    });

    for (const id of ['serial', 'tabenglog', 'tabnotes']) {
      const sp = $(id);
      if (sp) sp.addEventListener('scroll', onPaneScroll);
    }
    for (const t of document.querySelectorAll('.tab')) {
      t.addEventListener('click', () => {
        for (const x of document.querySelectorAll('.tab')) x.classList.remove('active');
        for (const x of document.querySelectorAll('.tabpage')) x.classList.remove('active');
        t.classList.add('active');
        $('tab' + t.dataset.tab).classList.add('active');
        /* логи: при входе на вкладку по умолчанию показываем последнюю строчку */
        if (/^(englog|notes)$/.test(t.dataset.tab)) {
          const sp = $('tab' + t.dataset.tab);
          stick.set(sp, true); sp.scrollTop = sp.scrollHeight;
        }
        if (backend) backend.regs();
        if (t.dataset.tab === 'regs' && backend) backend.code();
        if (t.dataset.tab === 'mods' && backend) backend.mods();
        if (t.dataset.tab === 'disk') Disk.refresh();
      });
    }

    /* сплиттеры: зажать мышкой (pointer) и тянуть.
     * #splitter — горизонтальное деление GOP/вкладки, #vsplit — экран/консоль. */
    const dragSplit = (handle, onPos) => {
      handle.addEventListener('pointerdown', (ev) => {
        ev.preventDefault();
        handle.classList.add('drag');
        document.body.style.cursor = getComputedStyle(handle).cursor;
        document.body.style.userSelect = 'none';
        const move = (e2) => onPos(e2);
        const up = () => {
          handle.classList.remove('drag');
          document.body.style.cursor = '';
          document.body.style.userSelect = '';
          window.removeEventListener('pointermove', move);
          window.removeEventListener('pointerup', up);
        };
        window.addEventListener('pointermove', move);
        window.addEventListener('pointerup', up);
      });
    };
    dragSplit($('splitter'), (e) => {
      const r = document.querySelector('main').getBoundingClientRect();
      const w = Math.min(Math.max(e.clientX - r.left, 340), r.width - 340);
      $('goppane').style.flex = '0 0 ' + Math.round(w) + 'px';
    });
    dragSplit($('vsplit'), (e) => {
      const r = $('goppane').getBoundingClientRect();
      const h = Math.min(Math.max(e.clientY - r.top, 60), r.height - 150);
      $('screenwrap').style.flex = '0 0 ' + Math.round(h) + 'px';
    });

    const dz = document.body;
    const dropHot = () => { if ($('tabdisk').classList.contains('active')) $('diskdrop').classList.add('hot'); };
    const dropCool = () => $('diskdrop').classList.remove('hot');
    /* судьбу файла решает расширение: .iso/.img/.ima — raw-носитель, остальные —
     * файлы в FAT32 (через «Load disk image…» можно любой); .fd — прошивка всегда.
     * .efi — приложение UEFI, образом прошивки (FD) быть не может, поэтому на
     * виртуальный диск оно уходит и без активной вкладки «Диск» */
    const RAW_EXT = /\.(iso|img|ima)$/i;
    const FW_EXT = /\.fd$/i;
    const DISK_EXT = /\.(efi|iso|img|ima)$/i;
    dz.addEventListener('dragover', (e) => { e.preventDefault(); dropHot(); });
    dz.addEventListener('dragleave', (e) => { if (e.target === dz) dropCool(); });
    dz.addEventListener('drop', (e) => {
      e.preventDefault(); dropCool();
      if (!e.dataTransfer.files.length) return;
      const all = [...e.dataTransfer.files];
      const fw = all.filter((f) => FW_EXT.test(f.name));
      if (fw.length) {
        /* .fd грузим как прошивку даже с активной вкладкой «Диск»: иначе образ
         * firmware уехал бы внутрь FAT-тома */
        loadFd(fw[fw.length - 1]);
        const skipped = all.filter((f) => !FW_EXT.test(f.name));
        if (skipped.length) {
          noteLn('disk: ' + skipped.map((f) => f.name).join(', ') +
            ' ignored — a .fd is always loaded as firmware; drop the rest again ' +
            'with the Disk tab open', 'warn');
        }
        return;
      }
      /* без .fd активная вкладка «Диск» означает «класть на виртуальный диск»;
       * вне неё туда же уходят расширения, прошивкой быть не могущие */
      const onDiskTab = $('tabdisk').classList.contains('active');
      if (!onDiskTab) {
        const mustDisk = all.filter((f) => DISK_EXT.test(f.name));
        if (!mustDisk.length) { loadFd(all[0]); return; }
        noteLn('disk: ' + mustDisk.map((f) => f.name).join(', ') +
          (mustDisk.length < all.length ? ' (and the files dropped with them)' : '') +
          ' — disk content, not a firmware image: going to the virtual disk', 'warn');
      }
      const imgs = all.filter((f) => RAW_EXT.test(f.name));
      const rest = all.filter((f) => !RAW_EXT.test(f.name));
      if (imgs.length) diskLoadImage(imgs[imgs.length - 1]);
      if (rest.length) diskInsertFiles(rest);
    });
    $('diskfile').addEventListener('change', (e) => {
      diskInsertFiles(e.target.files);
      e.target.value = '';
    });
    $('diskimg').addEventListener('change', (e) => {
      diskLoadImage(e.target.files[0]);
      e.target.value = '';
    });
    $('btndiskclear').addEventListener('click', () => Disk.clear());
    $('btndisksave').addEventListener('click', () => Disk.downloadImage());
    $('vdro').addEventListener('change', (e) => {
      Disk.setRo(e.target.checked);
      noteLn('disk: read-only for the guest ' + (e.target.checked ? 'on' : 'off') + ' — applies after Reset', 'warn');
    });

    // регистры обновляем по запросу, только когда вкладка активна
    setInterval(() => { if (backend && $('tabregs').classList.contains('active')) { backend.regs(); backend.code(); } }, 700);
    // «Модули»: снимок раз в секунду, пока вкладка открыта
    setInterval(() => { if (backend && $('tabmods').classList.contains('active')) backend.mods(); }, 1000);
    // «Диск»: снимок раз в 2 с, пока вкладка открыта (гость мог создать/изменить файл)
    setInterval(() => { if ($('tabdisk').classList.contains('active')) Disk.refresh(); }, 2000);
    // NV: периодический слепок во время работы (пережить «закрыли вкладку»)
    setInterval(() => { if (backend && isRunning) nvSaveNow(); }, 5000);

    /* единый файл: если хост не выбрал свой .fd — стартует встроенная прошивка */
    if (BUILTIN_FD) startBuiltIn();
  }

  document.addEventListener('DOMContentLoaded', bind);
})();
