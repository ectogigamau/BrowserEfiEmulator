/* js/ovmf.js — движок запуска РЕАЛЬНОЙ OVMF (x86_64) из OVMF.fd (эмуляция платформы QEMU i440FX).
 *
 *   * Память: 128 МБ RAM (0..0x8000000, sparse) + копия FD по 0xFFC00000 (4 МБ).
 *     Flash — обычная RAM-семантика: QemuFlashDetected решит «ведёт себя как RAM»
 *     и OVMF возьмёт EmuVariableFvb (переменные в памяти). pflash-набор не нужен.
 *   * Старт: прыжок прямо в SEC _ModuleEntryPoint (guest VA = flash_base + офсект PE +
 *     AddressOfEntryPoint), RBP = 0xFFFCC000 (SECFV base). ResetVector не выполняется.
 *   * Устройства (IO-хук + MMIO-хук APIC): fw_cfg 0x510/0x511 (селектор/FIFO) + DMA
 *     0x514/0x518 (структура FW_CFG_DMA_ACCESS {u32 ctrl BE, u32 len BE, u64 addr BE}),
 *     16550 COM1 (0x3F8, RX-очередь), 8042 PS/2 (0x60/0x64, минимум), CMOS 0x70/0x71,
 *     PIC 0x20/0xA1 (терпим), PCI CF8/CFC (00:00.0=8086:1237, 00:01.0=8086:7110 class
 *     06.01, 00:01.3=8086:7113 PM с PMBA@0x40=0xB001, 00:02.0=1234:1111 std VGA
 *     (vga.js: BAR0 16МБ LFB в памяти гостя, BAR2 MMIO-хук, DISPI)), PM timer 0xB008 (32-bit,
 *     3.579545 МГц), Local APIC MMIO 0xFEE00000 (timer; частоту OVMF берёт из
 *     PcdFSBClock=1 ГГц — калибровка не нужна).
 *   * Время: cpu.counter (инструкции) ≈ 100 МГц. APIC-счёт = 10 ед/инстр (1 ГГц),
 *     PM tick = counter * 3.579545/100e6 * ... = counter / 27.99.
 *   * Прерывания: истечение APIC timer + IF=1 -> полный кадр {rip, cs, rflags, (ss,rsp
 *     заполнители)} в стек (выровненный, как на железе), rip = шлюз IDT[вектор]
 *     (LIDT отслеживается интерпретатором), IF=0; IRETQ возвращает управление.
 *   * HLT: IF=1 — счётчик доматывается до истечения таймера (ожидание); IF=0 — стоп.
 *   * Сброс 0x92/0xCF9(bit1|bit2) — останов с причиной 'reset'.
 * Только Node/worker (BigInt).
 */
(function (global) {
  'use strict';
  // memory.js отдаёт класс в global.Memory; в Node (require) — объект {Memory}.
  // Различаем по типу: функция-класс vs модульный объект.
  const _memMod = global.Memory || require('./memory.js');
  const MemoryCls = (typeof _memMod === 'function') ? _memMod : _memMod.Memory;
   const X86Mod = global.X86 || require('./x86.js');            // {Cpu,...}
   if (!global.Jit) require('./jit.js');                        // {Jit} — транслятор горячих блоков
   const _vgaMod = global.Vga || require('./vga.js');           // {Vga} — PCI VGA (QEMU std)
   const VgaCls = (typeof _vgaMod === 'function') ? _vgaMod : _vgaMod.Vga;

  const RAM_TOP = 0x08000000;           // 128 МБ
  const FLASH_BASE = 0xFFC00000, FLASH_SIZE = 0x400000;
  const SECFV_VA = 0xFFFCC000;          // SECFV base (FD offset 0x3CC000)
  const WORK_AREA = 0x80B000;           // PcdOvmfWorkAreaBase (MEMFD+0xB000)
  const APIC_BASE = 0xFEE00000;
  const FSB_EQ = 100000000;             // ~100 МГц инструкций
  const APIC_RATE = 10;                 // APIC-таймер: 1 ГГц = 10 ед/инстр
  const PM_RATE = 3579545 / FSB_EQ;     // PM tick'ов на инструкцию

  // смещения регистров xAPIC
  const AP = {
    ID: 0x020, VER: 0x030, TPR: 0x080, APR: 0x090, PPR: 0x0A0, EOI: 0x0B0,
    LDR: 0x0D0, DFR: 0x0E0, SVR: 0x0F0, ERR: 0x280, ICR_LO: 0x300, ICR_HI: 0x310,
    LVT_TMR: 0x320, INIT: 0x380, CURR: 0x390, DIV: 0x3E0
  };

  const swap32 = (n) => (((n & 0xff) << 24) | (((n >>> 8) & 0xff) << 16) |
    (((n >>> 16) & 0xff) << 8) | ((n >>> 24) & 0xff)) >>> 0;
  function swap64(n) {
    n = BigInt.asUintN(64, BigInt(n));
    let r = 0n;
    for (let i = 0; i < 8; i++) r = (r << 8n) | ((n >> BigInt(8 * i)) & 0xffn);
    return r;
  }
  function hx(v) { try { return '0x' + BigInt(v).toString(16); } catch (e) { return String(v); } }
  const ZERO_BUF = new Uint8Array(65536);        // zero-fill для fw_cfg DMA (как dma_memory_set 0 в QEMU)

  // Поиск SEC-файла (GUID df1ccef6-f301-4a63-9661-fc6030dcc880) в FD-образе:
  // data = header(24) -> 'MZ' -> PE32+ (точка входа AddressOfEntryPoint).
  // Возвращает {entryOff (внутри fd), peOff} или null — null значит «не OVMF»
  // (в FV_RECOVERY.fd этого GUID нет — проверено на реальных образах).
  function scanSecEntry(fd) {
    if (!fd || fd.length < 0x10000) return null;
    const dv = new DataView(fd.buffer, fd.byteOffset, fd.byteLength);
    const u32 = (o) => dv.getUint32(o, true);
    for (let o = 0; o + 24 <= fd.length; o += 8) {
      if (u32(o) === 0xdf1ccef6 && u32(o + 4) === 0x4a63f301 &&
          u32(o + 8) === 0x60fc6196 && u32(o + 12) === 0x80c8dc30) {
        for (let p = o + 0x18; p < o + 0x118; p++) {
          if (fd[p] === 0x4d && fd[p + 1] === 0x5a) {
            const lf = u32(p + 0x3c);
            if (lf < 0x400 && p + lf + 0x100 < fd.length && u32(p + lf) === 0x00004550)
              return { entryOff: p + u32(p + lf + 24 + 0x10), peOff: p };
          }
        }
        return null;
      }
    }
    return null;
  }

  // Клавиатурное событие UI {scan EFI (SimpleTextIn.h), unicode} -> байты ANSI
  // в последовательовательный ConIn (TerminalDxe: ASCII + ESC-последовательности).
  const ANSI_SEQ = {
    0x01: '[A', 0x02: '[B', 0x03: '[C', 0x04: '[D', 0x05: '[H', 0x06: '[F',
    0x07: '[2~', 0x08: '[3~', 0x09: '[5~', 0x0A: '[6~',
    0x0B: '[11~', 0x0C: '[12~', 0x0D: '[13~', 0x0E: '[14~', 0x0F: '[15~',
    0x10: '[17~', 0x11: '[18~', 0x12: '[19~', 0x13: '[20~', 0x14: '[21~',
    0x15: '[23~', 0x16: '[24~'
  };
  function keyToAnsi(k) {
    const scan = (k && k.scan) | 0, uni = (k && k.unicode) | 0;
    if (scan === 0x17) return [0x1b];                          // ESC
    const sq = ANSI_SEQ[scan];
    if (sq) { const out = [0x1b]; for (let i = 0; i < sq.length; i++) out.push(sq.charCodeAt(i)); return out; }
    if (uni === 8 || uni === 9 || uni === 13) return [uni];    // BS, TAB, CR
    if (uni >= 32 && uni <= 126) return [uni];
    return [];
  }

  // ------------------------- CMOS/RTC -------------------------
  function makeCmos() {
    const c = new Uint8Array(256);
    c[0x0a] = 0x26; c[0x0b] = 0x02;              // status A/B: 24h, binary
    c[0x0d] = 0x80;                              // reg D: VRT=1 (valid), read-only как на QEMU
    c[0x0e] = 0x00; c[0x0f] = 0x80;              // diag ok, shutdown normal
    c[0x06] = 0x00; c[0x02] = 0x00; c[0x04] = 0x00;   // 00:00:00
    c[0x08] = 0x18; c[0x09] = 0x11; c[0x07] = 0x26;   // 18.11.2026 (binary)
    c[0x32] = 0x26;                                // century
    // память: 640K base; 15360K (1..16M); выше 16M — в 64K-чанках
    c[0x34] = 0x80; c[0x35] = 0x02;                // 0x0280 = 640K
    const kb = 15 * 1024;
    c[0x15] = (kb >> 8) & 0xff; c[0x16] = kb & 0xff;
    const hi = (RAM_TOP - 0x1000000) / 0x10000;    // чанков 64K выше 16M
    c[0x34] = hi & 0xff; c[0x35] = (hi >> 8) & 0xff;
    c[0x1b] = 0x00; c[0x1c] = 0x00; c[0x1d] = 0x00;
    return c;
  }

  // ------------------------- fw_cfg ---------------------------
  // Ключи — FIRMWARE_CONFIG_ITEM из OvmfPkg/Include/IndustryStandard/QemuFwCfg.h.
  // Данные items — big-endian (QEMU-семантика); EDK2 сам разворачивает.
  class FwCfg {
    constructor(ramTop) {
      this.items = new Map();       // key -> Uint8Array
      this.named = new Map();       // name -> {key, data}
      this.nextKey = 0x2000;
      this.sel = 0; this.off = 0;
      const le16 = (n) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n & 0xffff, true); return b; };
      const le32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, true); return b; };
      const le64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; };
      this._add(0x0000, new Uint8Array([0x51, 0x45, 0x4d, 0x55])); // signature 'QEMU' (порядок байт как строка)
      this._add(0x0001, le32(2));                       // interface version: 2 (FW_CFG_F_DMA=BIT1), LE как в QEMU
      this._add(0x0003, le64(ramTop));                  // ram_size (u64 LE)
      this._add(0x0004, le32(1));                      // graphics: включён (эмулирован std VGA)
      this._add(0x0005, le16(1));                       // smp cpu count (u16 LE)
      this._add(0x000c, new Uint8Array([0x00]));        // boot device: приоритет по умолчанию
      this._add(0x000e, le16(0));                       // boot menu wait: 0
      this._add(0x000f, le16(1));                       // max cpu count (u16 LE)
      this._add(0x8002, new Uint8Array([0x00]));      // irq0 override: нет
      // E820 (etc/e820): записи EFI_E820_ENTRY64 {u64 base, u64 len, u32 type}, LE (как в QEMU).
      // Проверено по реальноному QEMU (-M pc -m 128): etc/e820 = РОВНО 2 записи
      // (40 байт): usable [0, ram) + reserved [0xFD00000000, 0x10000000000) (64-бит
      // PCI-дыра). ЗАПРЕЩЕНО добавлять reserved для APIC/IOAPIC/HPET: PlatformPei
      // строит из них Reserved-ресурс HOB поверх MMIO-дыры, DxeCore делает GCD
      // дескриптор [FEE00000,FEE01000) без capability UC, и CpuDxe!
      // AddLocalApicMemorySpace ловит ASSERT (проверено на diff с qemu-ref).
      const ents = [
        [0x000000, RAM_TOP, 1],
        [0xFD00000000, 0x10000000000 - 0xFD00000000, 2],
      ];
      const buf = new Uint8Array(ents.length * 20);
      const dv = new DataView(buf.buffer);
      ents.forEach(([b, l, t], i) => {
        dv.setBigUint64(i * 20, BigInt(b), true);
        dv.setBigUint64(i * 20 + 8, BigInt(l), true);
        dv.setUint32(i * 20 + 16, t, true);
      });
      this._addFile('etc/e820', buf);
      this._dirDirty = true;
    }
    _add(key, data) { this.items.set(key >>> 0, data); }
    _addFile(name, data) {
      const key = this.nextKey++;
      this._add(key, data);
      this.named.set(name, { key, data });
      this._dirDirty = true;
      return key;
    }
    addFile(name, data) { return this._addFile(name, data); }   // внешний API (bootorder и т.п.)
    _dir() {
      const files = [...this.named.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
      const enc = new TextEncoder();
      const buf = new Uint8Array(4 + files.length * 64);
      const dv = new DataView(buf.buffer);
      dv.setUint32(0, files.length, false);
      let o = 4;
      for (const [name, f] of files) {
        dv.setUint32(o, f.data.length, false);
        dv.setUint16(o + 4, f.key, false);
        dv.setUint16(o + 6, 0, false);
        buf.set(enc.encode(name).subarray(0, 55), o + 8);      // NUL-padded, <=55+NUL
        o += 64;
      }
      this._add(0x0019, buf);
      this._dirDirty = false;
    }
    select(key) {
      this.sel = key >>> 0; this.off = 0;
      if (this.sel === 0x0019 && this._dirDirty) this._dir();
    }
    readByte() {
      const d = this.items.get(this.sel);
      if (!d) return 0;
      return this.off < d.length ? d[this.off++] : 0;
    }
    // DMA access: структура в памяти гостя {u32 ctrl BE, u32 len BE, u64 addr BE}
    // Как в QEMU: DMA и legacy FIFO разделяют ОДНУ выборку/смещение (this.sel/this.off).
    // Семантика QEMU fw_cfg_dma_transfer(): чтение НИКОГДА не ошибка — за концами
    // элемента или для пустых (legacy) буфер заполняется нулями; error (bit0)
    // ставится только на запись (!allow_write) или сбой DMA-памяти.
    dmaRun(mem, addr) {
      addr = Number(BigInt.asUintN(52, BigInt(addr)));
      const control = swap32(mem.readU32(addr));
      const length = swap32(mem.readU32(addr + 4));
      const gaddr = Number(BigInt.asUintN(52, swap64(mem.readU64(addr + 8))));
      const doSel = (control & 0x08) !== 0, doRd = (control & 0x02) !== 0,
            doSk = (control & 0x04) !== 0, doWr = (control & 0x10) !== 0;
      if (doSel) this.select((control >>> 16) & 0xffff);
      let err = 0, len = length >>> 0;
      const d = this.items.get(this.sel);
      if (doWr) {
        err = 1;                                   // writeable-файлов нет -> !allow_write
      } else if (doRd) {
        const avail = d ? Math.max(0, d.length - this.off) : 0;
        const n = Math.min(len, avail);
        if (n > 0) { mem.writeBytes(gaddr, d.subarray(this.off, this.off + n)); this.off += n; }
        for (let o = n; o < len; o += ZERO_BUF.length)   // zero-fill хвоста
          mem.writeBytes(gaddr + o, ZERO_BUF.subarray(0, Math.min(ZERO_BUF.length, len - o)));
      } else if (doSk) {
        if (d) this.off = Math.min(d.length, this.off + len);
      }
      mem.writeU32(addr, swap32(err ? 1 : 0));  // control := error (BE в памяти)
    }
  }

  // ------------------------- PCI (CF8/CFC) -------------------------
  class Pci {
    constructor() {
      this.cfg = new Map();     // (dev<<11|func<<8) -> Uint8Array(256)
      this.barMask = new Map(); // (dev<<11|func<<8) -> {w,f} побайтные маски BAR'ов 0x10..0x27
      this.addr = 0;
      this.onBar = null;        // (dev, func) -> после записи в BAR'ы (широкие доступы разложены в байты)
      const mk = (dev, func, vid, did, rev, cls, hdr, bars) => {
        const c = new Uint8Array(256);
        c[0x00] = vid & 0xff; c[0x01] = vid >> 8;
        c[0x02] = did & 0xff; c[0x03] = did >> 8;
        c[0x04] = 0x07;                              // cmd: IO|Memory|BusMaster
        c[0x07] = 0x02;                              // status
        c[0x08] = rev;
        c[0x09] = cls & 0xff; c[0x0A] = (cls >> 8) & 0xff; c[0x0B] = (cls >> 16) & 0xff;
        c[0x0E] = hdr;
        c[0x2C] = 0x36; c[0x2D] = 0x1b;              // subvendor QUM 0x1b36
        const key = (dev << 11) | (func << 8);
        this.cfg.set(key, c);
        if (bars) {                                  // sizing-маски: read ~(size-1)|type (как pci.c)
          const w = new Uint8Array(256), f = new Uint8Array(256);
          for (const k of Object.keys(bars)) {
            const idx = +k, size = bars[k].size, type = bars[k].type | 0;
            const inv = (~(size - 1)) >>> 0, r0 = 0x10 + 4 * idx;
            for (let b = 0; b < 4; b++) {
              w[r0 + b] = (inv >>> (8 * b)) & 0xff;
              if (b === 0) { f[r0] = type; w[r0] &= ~type & 0xff; }
            }
          }
          this.barMask.set(key, { w, f });
        }
        return c;
      };
      mk(0, 0, 0x8086, 0x1237, 0x02, 0x060000, 0x00);   // Host bridge (i440FX)
      mk(1, 0, 0x8086, 0x7110, 0x00, 0x060100, 0x80);   // ISA bridge
      const pm = mk(1, 3, 0x8086, 0x7113, 0x00, 0x068000, 0x80); // PM
      pm[0x40] = 0x01; pm[0x41] = 0xb0;                // PMBA = 0xB001 (bit0 = enable)
      mk(2, 0, 0x1234, 0x1111, 0x02, 0x030000, 0x00,   // QEMU Standard VGA (см. vga.js)
         { 0: { size: 0x1000000, type: 0x08 }, 2: { size: 0x1000, type: 0x00 } });
      const vb = mk(3, 0, 0x1AF4, 0x1001, 0x00, 0x010000, 0x00,  // virtio-blk legacy 0.9.5 (см. virtio.js)
         { 0: { size: 0x100, type: 0x01 } });                     // BAR0 = IO 256 B
      vb[0x2C] = 0xF4; vb[0x2D] = 0x1A;              // subsystem vendor 0x1AF4 (mk пишет QUM 1b36)
      vb[0x2E] = 0x02; vb[0x2F] = 0x00;              // subsystem id = VIRTIO_SUBSYSTEM_BLOCK_DEVICE
    }
    read(dev, func, reg, w) {
      const c = this.cfg.get((dev << 11) | (func << 8));
      if (!c) return (w === 4 ? 0xffffffff : w === 2 ? 0xffff : 0xff) >>> 0;
      let v = 0;
      for (let i = 0; i < w; i++) v |= c[(reg + i) & 0xff] << (8 * i);
      return w === 2 ? (v & 0xffff) : v >>> 0;
    }
    write(dev, func, reg, w, val) {
      const key = (dev << 11) | (func << 8);
      const c = this.cfg.get(key);
      if (!c) return;
      val = Number(val) >>> 0;
      const bm = this.barMask.get(key);
      let barTouched = false;
      for (let i = 0; i < w; i++) {
        const r = (reg + i) & 0xff;
        if (r <= 0x0f) continue;                       // заголовок защищён
        if (r >= 0x30 && r <= 0x33) continue;          // ROM BAR: размер 0 (Expansion ROM нет)
        const b = (val >>> (8 * i)) & 0xff;
        if (r >= 0x10 && r <= 0x27) {
          if (bm) {                                    // BAR: записываем разрешённые биты + type
            const nb = (b & bm.w[r]) | bm.f[r];
            if (c[r] !== nb) { c[r] = nb; if (bm.w[r]) barTouched = true; }
          }                                          // BAR без таблицы — read-as-zero
        } else c[r] = b;
      }
      if (barTouched && this.onBar) this.onBar(dev, func);
    }
  }

  // ------------------------- 8042 PS/2 (минимум) -------------------------
  class Keyboard {
    constructor() { this.out = []; }
    cmd(v) {  // запись в 0x64
      switch (v) {
        case 0x20: this.out.push(0x47); break;         // read command byte
        case 0x60: break;                              // write command byte (данные придут в 0x60)
        case 0xAA: this.out.push(0x55); break;         // self-test ok
        case 0xAB: this.out.push(0x00); break;         // interface test ok
        default: break;                                // AD/AE/... — без ответа
      }
    }
    data(v) {  // запись в 0x60
      switch (v) {
        case 0xFF: this.out.push(0xFA, 0xAA); break;   // BAT
        case 0xF2: this.out.push(0xFA, 0xAB, 0x83); break;  // id: MF2
        case 0xEE: this.out.push(0xEE); break;         // echo
        default: this.out.push(0xFA); break;           // ack
      }
    }
    feed(sc) { for (const b of sc) this.out.push(b); } // host: скан-код (make)
  }

  // ------------------------- движок ------------------------------
  class OvmfEngine {
    constructor(opts = {}) {
      this.opts = opts;
      this.serial = [];              // собранные строки лога OVMF
      this._sbuf = [];
      this.rawOut = opts.rawOut || null;    // fn(byte) — сырой поток в UI
      this.traps = [];
      this.instrTotal = 0;
      this.done = false;
      this.stopReason = null;
      this.portLog = new Map();      // неизвестные чтения портов
      this.writePorts = new Map();   // неизвестные записи
      this.fwcfg = new FwCfg(RAM_TOP);
      this.cpuSel = 0;                     // modern CPU hotplug block: W_CPU_SEL
      this.cmos = makeCmos();
      this.cmosIdx = 0;
      this.pci = new Pci();
      this.kbd = new Keyboard();
      this.uart = { lcr: 0x03, mcr: 0x08, scr: 0, dll: 0x0c, dlm: 0, rx: [] };
      this.apic = { svr: 0x1ff, lvt: 0x10000, div: 0, initial: 0, expiry: Infinity, armed: false };
      this.mem = new MemoryCls();
      this.mem.addRegion(0, RAM_TOP, 'ram');
      this.vga = new VgaCls(this.mem);                 // PCI 00:02.0 (QEMU std VGA, см. vga.js)
      this.vga.cfg = this.pci.cfg.get(2 << 11);
      // virtio-blk (PCI 00:03.0, см. virtio.js): носитель — «живой» Uint8Array от
      // opts.getDisk() (worker-owned FatDisk/raw); смена образа — по Reset прошивки.
      this.vblk = typeof global.VirtioBlkDev === 'function' ? new global.VirtioBlkDev(
        () => (this.opts.getDisk ? this.opts.getDisk() : null),
        { readOnly: !!this.opts.diskReadOnly }) : null;
      if (this.vblk) this.vblk.setMem(this.mem);
      this.vblkIoBase = 0;
      this.pci.onBar = (dev, func) => {
        if (dev === 2 && func === 0) this.vga.onBarWrite();
        else if (dev === 3 && func === 0 && this.vblk) {
          const c = this.pci.cfg.get(3 << 11);
          this.vblkIoBase = ((c[0x10] | (c[0x11] << 8) | (c[0x12] << 16) | (c[0x13] << 24)) & ~3) >>> 0;
        }
      };
      this.gop = this.vga;                             // конвейер кадра UI (takeSnapshot/onMode)
      this.fd = opts.fd ? Uint8Array.from(opts.fd) : null;
      this.cpu = null;
      this.ticks = 0;
      this.hltLoops = 0;
    }

    // ---- serial 16550 ----
    putc(b) {
      b &= 0xff;
      if (this.rawOut) this.rawOut(b);
      if (b === 0x0a || b === 0x0d) {
        if (this._sbuf.length) { let s = ''; for (const cb of this._sbuf) s += String.fromCharCode(cb); this.serial.push(s); this._sbuf = []; }
      } else this._sbuf.push(b >= 32 && b < 127 ? b : 0x3f);
    }
    feedKey(bytes) { this.kbd.feed(bytes); }

    pmTimer() { return Math.floor(this.cpu.counter * PM_RATE) >>> 0; }

    io(port, w, val, isWrite) {
      const mem = this.mem;
      val = Number(BigInt.asUintN(64, BigInt(val)));
      // ---- fw_cfg (QEMU spec: 0x510 = SELECTOR write / DATA fifo read; 0x511 = selector-only write) ----
      if (port >= 0x510 && port <= 0x51b) {
        if (!isWrite) {
          if (port === 0x510 || port === 0x511) {      // FIFO data (0x511 — vendor-устройства так читают)
            if (w === 1) return this.fwcfg.readByte();
            let v = 0;
            for (let i = 0; i < w; i++) v |= this.fwcfg.readByte() << (8 * i);
            return v >>> 0;
          }
          return 0;                                   // 0x514..0x51b чтения нет
        }
        if (port === 0x510 || port === 0x511) { this.fwcfg.select(val & 0xffff); return undefined; }
        // DMA address: IoWrite32(0x514, BE(hi)); IoWrite32(0x518, BE(lo)) -> запуск
        const hi = swap32(val >>> 0);
        if (port === 0x514) { this._dmaHi = hi; return undefined; }
        if (port === 0x518) {
          this.fwcfg.dmaRun(mem, (BigInt(this._dmaHi >>> 0) << 32n) | BigInt(hi >>> 0));
          return undefined;
        }
        return undefined;                             // 0x515..0x517, 0x519..b — не используются
      }
      // ---- COM1 16550 ----
      if (port >= 0x3f8 && port <= 0x3ff) {
        const r = port - 0x3f8, u = this.uart;
        if (isWrite) {
          if (r === 0) { if (u.lcr & 0x80) u.dll = val; else this.putc(val); }
          else if (r === 1) { if (u.lcr & 0x80) u.dlm = val; }
          else if (r === 2) { if (val & 0x02) u.rx.length = 0; }
          else if (r === 3) u.lcr = val;
          else if (r === 4) u.mcr = val;
          else if (r === 7) u.scr = val;
          return undefined;
        }
        if (r === 0) return (u.lcr & 0x80) ? u.dll : (u.rx.length ? u.rx.shift() : 0);
        if (r === 1) return (u.lcr & 0x80) ? u.dlm : 0x01;   // IIR: no interrupt
        if (r === 2) return 0x01;                            // FCR read-as-IIR
        if (r === 3) return u.lcr;
        if (r === 4) return u.mcr;
        if (r === 5) return 0x60 | (u.rx.length ? 0x01 : 0); // LSR: THRE|TEMT (+DR)
        if (r === 6) return 0xa0;                            // MSR: DSR|CTR? DSR|CTS|DDSD? — стабильно
        if (r === 7) return u.scr;
        return 0;
      }
      // ---- PS/2 8042 ----
      if (port === 0x60) {
        if (isWrite) { this.kbd.data(val); return undefined; }
        return this.kbd.out.length ? this.kbd.out.shift() : 0;
      }
      if (port === 0x64) {
        if (isWrite) { this.kbd.cmd(val); return undefined; }
        return this.kbd.out.length ? 0x01 : 0x00;             // bit0=output full; input всегда готов
      }
      // ---- CMOS ----
      if (port === 0x70) { if (isWrite) this.cmosIdx = val & 0x7f; return undefined; }
      if (port === 0x71) {
        // регистры C (0x0c) и D (0x0d) только для чтения (как mc146818/QEMU):
        // PcRtc пишет PcdInitialValueRtcRegisterD=0, но VRT должен остаться 1
        if (isWrite) { if (this.cmosIdx !== 0x0c && this.cmosIdx !== 0x0d) this.cmos[this.cmosIdx] = val; }
        else return this.cmos[this.cmosIdx];
        return undefined;
      }
      // ---- PCI VGA legacy I/O: DISPI index/data + 0x3B0..0x3DF (минимум, raz/wi) ----
      if (port === 0x1ce || port === 0x1cf) {
        if (isWrite) { this.vga.indexWrite(val); return undefined; }
        return this.vga.dispiIndex & 0xff;
      }
      if (port === 0x1d0 || port === 0x1d1) {
        if (isWrite) { this.vga.dataWrite(val); return undefined; }
        return this.vga.dataRead(w);
      }
      if (port >= 0x3b0 && port <= 0x3df) {
        if (isWrite) {
          for (let i = 0; i < w; i++) this.vga.portWrite(port + i, (val >>> (8 * i)) & 0xff);
          return undefined;
        }
        let v = 0;
        for (let i = 0; i < w; i++) v |= this.vga.portRead(port + i) << (8 * i);
        return v >>> 0;
      }
      // ---- virtio-blk legacy: BAR0 IO (PCI 00:03.0, см. virtio.js) ----
      // Доступы гостя (VirtioPciDeviceDxe) всегда в границах одного регистра
      // (u64 режет на два u32), поэтому ширину передаём в модель как есть.
      if (this.vblk && this.vblkIoBase && port >= this.vblkIoBase && port < this.vblkIoBase + 0x100) {
        const off = port - this.vblkIoBase;
        if (isWrite) { this.vblk.ioWrite(off, val, w > 4 ? 4 : w); return undefined; }
        return this.vblk.ioRead(off, w > 4 ? 4 : w) >>> 0;
      }
      // ---- PIC 8259 (терпим, прерывания не подаём через него) ----
      if (port === 0x20 || port === 0x21 || port === 0xa0 || port === 0xa1) {
        if (!isWrite) return (port & 1) ? 0xff : 0x08;
        return undefined;
      }
      // ---- PCI CF8/CFC (широкие доступы: рег = (CF8.reg + (port-0xCFC)), побайтно) ----
      if (port === 0xcf8) { if (isWrite) this.pci.addr = val >>> 0; return undefined; }
      if (port >= 0xcfc && port <= 0xcff) {
        const a = this.pci.addr;
        const dev = (a >> 11) & 0x1f, func = (a >> 8) & 7;
        const reg = ((a & 0xff) + (port - 0xcfc)) & 0xff;
        if (isWrite) {
          for (let i = 0; i < w; i++) this.pci.write(dev, func, (reg + i) & 0xff, 1, (val >>> (8 * i)) & 0xff);
          return undefined;
        }
        let v = 0;
        for (let i = 0; i < w; i++) v |= this.pci.read(dev, func, (reg + i) & 0xff, 1) << (8 * i);
        return v >>> 0;
      }
      // ---- Modern CPU hotplug block (PIIX4 0xAF00): один CPU ----
      // W_CPU_SEL(0x00)=sel; R_CPU_STAT(0x04): CPU0 ENABLED; RW_CMD_DATA(0x08):
      // читатель обратно видит селектор, если он валиден; для sel!=0 — 0,
      // этим цикл подсчёта возможных CPU у OVMF и обрывается на Possible=1.
      if (port >= 0xaf00 && port <= 0xaf0f) {
        const off = port - 0xaf00;
        if (isWrite) {
          if (off === 0 && w === 4) this.cpuSel = val >>> 0;
          return undefined;
        }
        if (off === 4) return this.cpuSel === 0 ? 0x01 : 0x00;      // CPU_STAT: ENABLED только у CPU0
        return this.cpuSel === 0 ? (this.cpuSel >>> 0) : 0;
      }
      // ---- ACPI PM (PIIX4, PMBA=0xB001): таймер на +8 ----
      if (port >= 0xb000 && port <= 0xb00f) {
        const off = port - 0xb000;
        if (!isWrite && off === 8) {
          const t = this.pmTimer();
          return (w === 1 ? t & 0xff : w === 2 ? t & 0xffff : t) >>> 0;
        }
        return undefined;
      }
      // ---- сброс / отладка ----
      // 0x92: bit1 — A20 gate (ОБЯЗАТЕЛЬНО игнорировать: identity-модель, A20 всегда «включена»).
      // 0xCF9: bit0 — system reset, bit1 — CPU reset (QEMU semantics).
      if (port === 0x92) return undefined;
      if (port === 0xcf9) {
        if (isWrite && (val & 0x03)) { this.resetRequested = true; this.done = true; this.stopReason = 'reset'; }
        return undefined;
      }
      if (port === 0xe9) { if (isWrite) this.putc(val); return undefined; }
      // isa-debugcon (0x402): дефолтный порт отладки OVMF (PcdDebugIoPort, OvmfPkg/README).
      // Семантика QEMU: каждый байт записи идёт в отладочную консоль; портов-читателей нет — 0.
      if (port === 0x402) {
        if (isWrite) for (let i = 0; i < w; i++) this.putc((val >>> (8 * i)) & 0xff);
        return 0;
      }
      // ---- прочее: терпим ----
      if (isWrite) this.writePorts.set(port, (this.writePorts.get(port) || 0) + 1);
      else { this.portLog.set(port, (this.portLog.get(port) || 0) + 1); return 0; }
      return undefined;
    }

    // ---- Local APIC MMIO (hook передаёт полный адрес) ----
    apicRead(a, w) {
      const r = (a - APIC_BASE) & 0xfff;
      switch (r) {
        case AP.VER: return 0x00050014;
        case AP.SVR: return this.apic.svr;
        case AP.LVT_TMR: return this.apic.lvt;
        case AP.DIV: return this.apic.div;
        case AP.INIT: return this.apic.initial >>> 0;
        case AP.CURR: {
          if (!this.apic.armed) return this.apic.initial >>> 0;
          const rem = BigInt(this.apic.expiry) - BigInt(this.cpu.counter);
          return rem > 0n ? Number(rem % 0x100000000n) : 0;
        }
        case AP.LDR: return 0x01000000;
        case AP.DFR: return 0xffffffff;
        default: return 0;   // ID/TPR/APR/PPR/ISR/IRR/ESR — нули
      }
    }
    apicWrite(a, w, v) {
      const r = (a - APIC_BASE) & 0xfff;
      v = Number(BigInt.asUintN(32, BigInt(v)));
      switch (r) {
        case AP.DIV: this.apic.div = v; break;
        case AP.LVT_TMR: this.apic.lvt = v; break;
        case AP.INIT:
          this.apic.initial = v >>> 0;
          if (v === 0) this.apic.armed = false;
          else {
            this.apic.expiry = BigInt(this.cpu.counter) + BigInt(Math.max(1, Math.ceil(v / APIC_RATE)));
            this.apic.armed = true;
          }
          break;
        case AP.SVR: this.apic.svr = v; break;
        case AP.EOI: case AP.TPR: default: break;
      }
    }

    // ---- CPUID (GenuineIntel, без гипервизора/AVX/RDRAND — OVMF идёт по простому пути) ----
    cpuid(cpu) {
      const leaf = Number(cpu.rax & 0xffffffffn);
      let a = 0, b = 0, c = 0, d = 0;
      switch (leaf) {
        case 0x00000000: a = 0x16; b = 0x756e6547; d = 0x49656e69; c = 0x6c65746e; break;
        case 0x00000001:
          a = 0x000206a7; b = 0x00000800;
          c = 0x0000039d;                    // SSE3..SSSE3 (без AVX/RDRAND/HV)
          d = 0x1f8bfbff;
          break;
        case 0x0000000a: break;              // PMU: ничего
        case 0x0000000d: a = 0x3; b = 0x400; c = 0x400; d = 0; break;   // x87+SSE
        case 0x80000000: a = 0x80000008; b = 0x756e6547; d = 0x49656e69; c = 0x6c65746e; break;
        case 0x80000001: c = 0x00000001; d = 0x28100800; break;         // SYSCALL|NX|RDTSCP|LM (без 1GB — как qemu64)
        case 0x80000008: c = 0x00003028; break;                          // 40/48 бит
        default: break;
      }
      cpu.rax = BigInt(a >>> 0); cpu.rbx = BigInt(b >>> 0);
      cpu.rcx = BigInt(c >>> 0); cpu.rdx = BigInt(d >>> 0);
    }

    rdmsr(cpu, n) {
      switch (n) {
        case 0x01b: return this.msrApicBase ?? 0xfee00900n;   // APIC base: EN | BSP
        case 0xc0000080: return this.msrEfer ?? 0x500n;       // EFER: LME|LMA (reset QEMU 64-bit ROM); NXE ставит OVMF
        case 0x03a: return 0x01n;                    // FEATURE_CONTROL: lock, без VMX
        case 0x2ff: return 0x00000c00n;              // MTRRdefType: WBE=1 (bit10)
        case 0x2fa: return 0x06n;                    // defType: WB
        default:
          if (n >= 0x200 && n <= 0x213) return 0n;   // variable MTRR: невалидны
          if (n >= 0x250 && n <= 0x259) return 0x06060606n;
          return 0n;                                 // в т.ч. SEV status 0xc0010131
      }
    }

    attach() {
      const cpu = this.cpu;
      cpu.hooks.io = (p, w, v, isW) => this.io(p, w, v, isW);
      cpu.hooks.cpuid = (c) => this.cpuid(c);
      cpu.hooks.rdmsr = (c, n) => this.rdmsr(c, n);
      cpu.hooks.wrmsr = (c, n, v) => {
        if (n === 0x01b) this.msrApicBase = BigInt.asUintN(64, BigInt(v));
        else if (n === 0xc0000080) this.msrEfer = BigInt.asUintN(64, BigInt(v));  // EFER (NXE и т.п.)
      };
      // TSC: 1 ГГц (PcdFSBClock), инструкций ~100 МГц -> 10 тиков счётчика на инструкцию.
      cpu.hooks.rdtsc = (c) => c.counter * APIC_RATE;
      cpu.hooks.hlt = (c) => {
        // true = продолжить выполнение (после сдвига счётчика к истечению таймера)
        if (c.flags.if && this.apic.armed) {
          if (BigInt(c.counter) < BigInt(this.apic.expiry)) c.counter = Number(this.apic.expiry);
          return true;
        }
        return false;   // fallthrough -> run() вернёт 'hlt'
      };
      cpu.hooks.unsupported = (c, err) => {
        const d = err && err.detail ? err.detail : {};
        this.traps.push({ rip: hx(d.rip ?? c.rip), msg: err && err.message, bytes: d.bytes });
        return false;   // бросаем — внешний цикл зафиксирует останов
      };
      this.mem.hookRegion(APIC_BASE, 0x1000, 'apic',
        (a, w) => this.apicRead(a, w),
        (a, w, v) => this.apicWrite(a, w, v));
      // MMIO-хук BAR2 VGA: один объект с мутируемым base (устанавливается при
      // программировании BAR2, до этого не матчит никогда) — скан хуков не растёт.
      this.mem.hookRegion(0x100000000, 0x1000, 'vga-mmio',
        (a, w) => this.vga.mmioRead(a, w),
        (a, w, v) => this.vga.mmioWrite(a, w, v));
      this.vga.hook = this.mem.hooks[this.mem.hooks.length - 1];
    }

    loadFd(fd) {
      this.fd = fd instanceof Uint8Array ? fd : Uint8Array.from(fd);
      if (!this._fdRegion) { this.mem.addRegion(FLASH_BASE, FLASH_SIZE, 'flash'); this._fdRegion = true; }
      this.mem.writeBytes(FLASH_BASE, this.fd);
      this._fdLoaded = true;
    }

    // SEC-файл (GUID df1ccef6-f301-4a63-9661-fc6030dcc880) -> PE32 -> точка входа
    findSecEntry() {
      if (!this.fd) throw new Error('loadFd(fd) first');
      const s = scanSecEntry(this.fd);
      return s ? { entry: FLASH_BASE + s.entryOff, peOff: s.peOff } : null;
    }

    // ---- host-диск: virtio-blk (PCI 00:03.0). Носитель приходит извне через
    // opts.getDisk() (worker-owned FatDisk/raw-образ), см. js/virtio.js и js/fat.js.
    // Смена содержимого гостем пишется прямо в носитель; смена самого образа
    // (добавление файлов/размер) становится видна после Reset прошивки.

    boot() {
      if (!this._fdLoaded) this.loadFd(this.fd || this.opts.fd);
      const sec = this.findSecEntry();
      if (!sec) throw new Error('SEC entry not found in FD');
      this.entry = sec.entry;
      this.cpu = new X86Mod.Cpu(this.mem, { hooks: {}, jit: this.opts.jit });
      this.attach();
      const cpu = this.cpu;
      // стартовое состояние как после reset-вектора QEMU (16/32-бит трамплин пропущен):
      cpu.rbp = BigInt(SECFV_VA);     // @param: base загрузочного FV
      cpu.rax = 0n;                   // BIST = 0
      cpu.rdi = 0n;                   // = 0 (BSP)
      cpu.rsp = 0n;                   // SecEntry сам выставит стек временной RAM
      this.mem.writeU32(WORK_AREA, 0);   // WorkArea.GuestType = NonEncrypted
      // Initial page tables — копия CreatePageTables4Level из reset-вектора (identity
      // 0..4GB, 2МБ-страницы) в PcdOvmfSecPageTablesBase; ASSERT в SecMain.c сверяет CR3.
      const PT = 0x800000;
      for (let p = PT; p < PT + 6 * 0x1000; p += 8) this.mem.writeU64(p, 0n);
      this.mem.writeU64(PT, BigInt(PT + 0x1000) | 0x23n);                    // PML4[0]
      for (let i = 0; i < 4; i++)                                            // PDPT: 4x1GB
        this.mem.writeU64(PT + 0x1000 + 8 * i, BigInt(PT + 0x2000 + 0x1000 * i) | 0x23n);
      for (let i = 0; i < 2048; i++)                                         // 2048x2MB
        this.mem.writeU64(PT + 0x2000 + 8 * i, (BigInt(i) << 21n) | 0xE3n);
      cpu.crReg = new Array(16).fill(0n);
      cpu.crReg[3] = BigInt(PT);              // AsmReadCr3() == PcdOvmfSecPageTablesBase
      cpu.setRip(sec.entry);
      return { entry: sec.entry };
    }

    // Доставка прерывания из IDT: полный кадр {rip, cs, rflags, rsp, ss} (как на железе,
    // 40 байт — стек обработчика остаётся 16-выровненным).
    deliverTimer(cpu) {
      const idt = cpu.idtr;
      if (!idt || idt.base === 0n) { this.apic.armed = false; return false; }
      if ((this.apic.lvt & 0x10000) !== 0) { this.apic.armed = false; return false; }  // masked
      const vector = this.apic.lvt & 0xff;
      if (vector === 0) return false;
      const gate = Number(idt.base + BigInt(vector) * 16n);
      // Шлюз прерывания 64-бит (SDM 6.12): offset = [gate+8..15]:63:32 | [gate..1]:15:0;
      // байты 2-3 — селектор CS, 4 — IST, 5 — type/attr. НЕ читать offset как u64@gate!
      const gateSel = this.mem.readU16(gate + 2);
      const rip = BigInt(cpu.rip);
      const fl = cpu.flags;
      let rflags = 0x2n;
      if (fl.cf) rflags |= 0x1n; if (fl.pf) rflags |= 0x4n; if (fl.af) rflags |= 0x10n;
      if (fl.zf) rflags |= 0x40n; if (fl.sf) rflags |= 0x80n; if (fl.tf) rflags |= 0x100n;
      if (fl.if) rflags |= 0x200n; if (fl.df) rflags |= 0x400n; if (fl.of) rflags |= 0x800n;
      rflags |= 0x3000n;                                          // IOPL=3
      let rsp = Number(cpu.rsp);
      this.mem.writeU64(rsp - 8, 0x18n);                           // SS (заполнитель; сегменты не проверяем)
      this.mem.writeU64(rsp - 16, cpu.rsp);                        // RSP
      this.mem.writeU64(rsp - 24, rflags);
      this.mem.writeU64(rsp - 32, BigInt(gateSel));                // CS — селектор из шлюза
      this.mem.writeU64(rsp - 40, rip);
      cpu.rsp = BigInt(rsp - 40);
      // Offset = [gate+8..15]:63:32 | [gate+6..7]:31:16 | [gate..1]:15:0 (SDM 6-12, 16-байтный шлюз)
      const offLo = BigInt(this.mem.readU16(gate));
      const offMid = BigInt(this.mem.readU16(gate + 6));
      const offHi = BigInt(this.mem.readU32(gate + 8));
      const target = Number(((offHi << 32n) | (offMid << 16n) | offLo) & 0xFFFFFFFFFFFFn);
      if (target === 0) { this.apic.armed = false; return false; }  // нулевой шлюз — не куда идти
      cpu.setRip(target);
      cpu.flags.if = 0;
      // режимы LVT (биты 17-18): 0=one-shot, 1=periodic, 0b11=TSC-deadline
      const mode = (this.apic.lvt >> 17) & 3;
      if (mode === 1 && this.apic.initial !== 0) {
        this.apic.expiry = BigInt(cpu.counter) + BigInt(Math.max(1, Math.ceil(this.apic.initial / APIC_RATE)));
        this.apic.armed = true;
      } else {
        this.apic.armed = false;
      }
      this.ticks++;
      return true;
    }

    // Выполнить до chunk инструкций, доставляя таймер на границах.
    runChunk(chunk = 1000000) {
      const cpu = this.cpu;
      if (this.done) return { reason: this.stopReason || 'done', count: 0 };
      if (this.apic.armed && BigInt(cpu.counter) >= BigInt(this.apic.expiry) && cpu.flags.if) {
        this.deliverTimer(cpu);
      }
      let n = chunk;
      if (this.apic.armed && BigInt(cpu.counter) < BigInt(this.apic.expiry)) {
        const rem = Number(BigInt(this.apic.expiry) - BigInt(cpu.counter));
        if (rem < n) n = Math.max(rem, 1);
      }
      const r = cpu.run(n);
      this.instrTotal += r.count;
      if (r.reason === 'count') { this.hltLoops = 0; return r; }
      if (r.reason === 'hlt') {
        if (cpu.flags.if && this.apic.armed) {
          if (BigInt(cpu.counter) < BigInt(this.apic.expiry)) cpu.counter = Number(this.apic.expiry);
          return { reason: 'count', rip: cpu.rip, count: r.count };
        }
        if (cpu.flags.if) {                       // IF=1, но ждать нечего — тупик
          if (++this.hltLoops > 4) { this.done = true; this.stopReason = 'hlt-idle'; }
          return this.done ? r : { reason: 'count', rip: cpu.rip, count: r.count };
        }
        this.done = true; this.stopReason = 'hlt(if=0)';
        return r;
      }
      this.done = true; this.stopReason = r.reason;
      if (r.error) this.lastError = r.error;
      return r;
    }

    // Крутить до done / лимита инструкций; onProgress(status) — опционально.
    run(maxInstr = 2_000_000_000, chunk = 1_000_000, onProgress = null) {
      let last = null;
      while (!this.done) {
        last = this.runChunk(chunk);
        if (this.instrTotal > maxInstr) { this.done = true; this.stopReason = 'maxInstr'; break; }
        if (onProgress) onProgress(this.status());
      }
      return last || { reason: this.stopReason, count: 0 };
    }

    status() {
      return {
        done: this.done, stopReason: this.stopReason, instrTotal: this.instrTotal,
        ticks: this.ticks, serialLines: this.serial.length,
        traps: this.traps.slice(0, 8), rip: this.cpu ? hx(this.cpu.rip) : undefined,
        apic: { ...this.apic },
        unknownReadPorts: [...this.portLog.entries()].sort((x, y) => y[1] - x[1]).slice(0, 12),
        writePorts: [...this.writePorts.entries()].sort((x, y) => y[1] - x[1]).slice(0, 12)
      };
    }
  }

  const Api = { OvmfEngine, FwCfg, Pci, Keyboard, hx, APIC_BASE, RAM_TOP, FLASH_BASE, SECFV_VA,
    looksLike: (fd) => scanSecEntry(fd) !== null, keyToAnsi };
  global.Ovmf = Api;
  if (typeof module !== 'undefined' && module.exports) module.exports = Api;
})(typeof window !== 'undefined' ? window : globalThis);
