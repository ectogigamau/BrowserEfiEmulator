/* js/vga.js — PCI VGA (QEMU Standard VGA, 1234:1111) для OvmfEngine.
 *
 * Host-эмулируемое устройство (как fw_cfg/UART): движок передаёт ему
 * PCI-конфиг (dev 2 fn 0), writes в BAR2 через MMIO-хук памяти и
 * legacy-порты DISPI (0x1CE/0x1D0) + подмножество 0x3B0..0x3DF.
 *
 * Спецификация — other/qemu:
 *   hw/display/vga-pci.c   — BAR0 = 16 МБ LFB (prefetchable), BAR2 = 4 КБ MMIO:
 *                            EDID 0x000.., IOPORT-зеркало 0x400..0x41F
 *                            (порты 0x3C0..0x3DF; EDK2: off = 0x400-0x3c0+port),
 *                            BOCHS DISPI 0x500..0x515 (index = (off-0x500)>>1,
 *                            16-бит), QEXT 0x600..0x607 (SIZE=8, BYTEORDER=0 => LE).
 *   hw/display/vga.c       — vbe_fixup_regs / vbe_ioport_write_data (DISPI).
 *   include/hw/display/bochs-vbe.h — индексы/константы.
 *
 * LFB живёт в ПАМЯТИ ГОСТЯ: при программировании BAR0 добавляется RAM-область,
 * поэтому пиксельные записи гостя (GOP Blt, ClearScreen) выполняются на полной
 * скорости без ловушек. takeSnapshot() читает кадр через mem.readBytes и
 * конвертирует 0x00RRGGBB -> RGBA. Выводится только 32 bpp — ровно то, что
 * выставляют режимы QemuVideoDxe (QemuVideoBochsAddMode фиксирует глубину 32).
 */
(function (global) {
  'use strict';

  const VRAM = 16 << 20;                       // 16 МБ (VGA_RAM_SIZE у QEMU)
  // DISPI-индексы (bochs-vbe.h)
  const D = { ID: 0, XRES: 1, YRES: 2, BPP: 3, ENABLE: 4, BANK: 5,
              VW: 6, VH: 7, XOFF: 8, YOFF: 9, NB: 10 };
  // флаги ENABLE (bochs-vbe.h): ENABLED 0x01, GETCAPS 0x02, LFB 0x40, NOCLEARMEM 0x80
  const ENABLED = 0x01, GETCAPS = 0x02, LFBEN = 0x40, NOCLEAR = 0x80;
  const BOCHS_OFF = 0x500;                     // PCI_VGA_BOCHS_OFFSET (зеркало портов — 0x400..0x41F)
  const VMEM64K = 10;                          // INDEX_VIDEO_MEMORY_64K — не в vbe_regs
  const MAX_X = 16000, MAX_Y = 12000;

  class Vga {
    constructor(mem) {
      this.mem = mem;
      this.cfg = null;                 // Uint8Array(256) конфига dev 2 (ставит движок)
      this.hook = null;                // объект хука BAR2 (base мутируется при программировании)
      this.regs = new Uint16Array(D.NB);
      this.regs[D.ID] = 0xB0C5;        // VBE_DISPI_ID5
      this.enabled = false; this.lfb = false;
      this.bits = 0; this.lineOffset = 0; this.bankMask = 0;
      this.bar0 = -1; this.bar2 = -1;  // программируемые базовые адреса (-1 — нет)
      // legacy-регистры (состояние минимально: гость их только «трогает»)
      this.misc = 0; this.attrIdx = 0; this.attrFF = 0;
      this.seqIdx = 0; this.crtcIdx = 0; this.grIdx = 0;
      this.palIdx = 0; this.dacMask = 0;
      this.dispiIndex = 0;             // порт-индекс legacy DISPI (0x1CE)
      // снимки
      this._scratch = null; this._su32 = null; this._ck = -1;
      this._sw = 0; this._sh = 0; this._mw = -1; this._mh = -1;
      this.onMode = null;              // (w, h) — новый режим (UI)
    }

    /* ---------------- PCI config: отклик на запись BAR'ов ----------------
       Вызывается движком после побайтовой записи в 0x10..0x27. Значения
       промежуточных состояний (старшие байты ещё 0xFF от sizing-пробы) и
       sizing-маска 0xFFFFFFF0 отбраковываются проверкой диапазона. */
    onBarWrite() {
      const c = this.cfg;
      if (!c) return;
      const b0 = ((c[0x10] | (c[0x11] << 8) | (c[0x12] << 16) | (c[0x13] << 24)) & 0xfffffff0) >>> 0;
      if (b0 !== this.bar0 && b0 >= 0x01000000 && b0 + VRAM <= 0xFFC00000) {
        this.bar0 = b0;
        this.mem.addRegion(b0, VRAM, 'vga-lfb');   // LFB = обычная RAM-семантика
      }
      const b2 = ((c[0x18] | (c[0x19] << 8) | (c[0x1a] << 16) | (c[0x1b] << 24)) & 0xfffffff0) >>> 0;
      if (b2 !== this.bar2) {
        if (b2 >= 0x01000000 && b2 + 0x1000 <= 0xFFC00000) {
          this.bar2 = b2;
          if (this.hook) this.hook.base = b2;
        } else if (this.hook) {
          this.bar2 = -1; this.hook.base = 0x100000000;  // не матчится никогда
        }
      }
    }

    /* ---------------- BAR2 MMIO (хук; addr абсолютный) ---------------- */
    mmioRead(addr, w) {
      const off = addr - this.bar2;
      if (off < 0) return 0;
      if (off >= 0x600 && off < 0x608)           // QEXT: SIZE=8, BYTEORDER=LE
        return w === 1 ? ((off & 3) === 0 ? 0x08 : 0) : (off === 0x600 ? 8 : 0);
      if (off >= BOCHS_OFF && off < BOCHS_OFF + 0x16) {   // DISPI: index = (off-0x500)>>1
        const i = (off - BOCHS_OFF) >> 1;
        const v = this.dispiRead(i);
        if (w === 1) return (off & 1) ? (v >> 8) & 0xff : v & 0xff;
        if (w === 4) return (this.dispiRead(i) | (this.dispiRead((i + 1) & 0xff) << 16)) >>> 0;
        return v & 0xffff;
      }
      if (off >= 0x400 && off < 0x420) {         // зеркало портов 0x3C0..0x3DF (0x20 байт)
        if (w === 1) return this.portRead(0x3c0 + (off - 0x400));
        let v = 0;
        for (let i = 0; i < w; i++) v |= this.portRead(0x3c0 + (off - 0x400) + i) << (8 * i);
        return v >>> 0;
      }
      return 0;                                  // EDID / unassigned
    }

    mmioWrite(addr, w, val) {
      const off = addr - this.bar2;
      if (off < 0) return;
      val = Number(val) >>> 0;
      if (off >= 0x600 && off < 0x608) return;   // byteorder: LE, пишем — игнор
      if (off >= BOCHS_OFF && off < BOCHS_OFF + 0x16) {
        const i = (off - BOCHS_OFF) >> 1;
        if (w === 1) {                            // RMW 16-битного слова (QEMU impl size 2)
          const cur = this.dispiRead(i);
          this.dispiWrite(i, (off & 1) ? ((cur & 0x00ff) | (val << 8)) : ((cur & 0xff00) | val));
        } else if (w === 4) {
          this.dispiWrite(i, val & 0xffff);
          this.dispiWrite((i + 1) & 0xff, (val >>> 16) & 0xffff);
        } else this.dispiWrite(i, val & 0xffff);
        return;
      }
      if (off >= 0x400 && off < 0x420) {          // зеркало портов 0x3C0..0x3DF
        for (let i = 0; i < w; i++) this.portWrite(0x3c0 + (off - 0x400) + i, (val >>> (8 * i)) & 0xff);
        return;
      }
    }

    /* ---------------- DISPI-регистры (vga.c) ---------------- */
    dispiRead(i) {
      if (i < D.NB) {
        if (this.regs[D.ENABLE] & GETCAPS) {      // запрос возможностей
          if (i === D.XRES) return MAX_X;
          if (i === D.YRES) return MAX_Y;
          if (i === D.BPP) return 32;
        }
        return this.regs[i];
      }
      if (i === VMEM64K) return VRAM >> 16;      // 256 × 64 КБ
      return 0;
    }

    dispiWrite(i, val) {
      val = (val | 0) & 0xffff;
      if (i >= D.NB) return;                      // VIDEO_MEMORY_64K — только чтение
      const wasEnabled = this.enabled;
      this.regs[i] = val;
      if (i === D.ENABLE) {
        this.enabled = (val & ENABLED) !== 0;
        this.lfb = (val & LFBEN) !== 0;
        this.bankMask = this.enabled ? (VRAM >> 16) - 1 : 0;
      }
      this.fixup();
      if (i === D.ENABLE) {
        // как в QEMU: сброс экрана только на переходе выключено->включено и
        // если не выставлен NOCLEARMEM
        if (this.enabled && !wasEnabled && !(val & NOCLEAR) && this.bar0 >= 0 && this.lineOffset) {
          const n = Math.min(this.regs[D.YRES] * this.lineOffset, VRAM);
          try { this.mem.fillMem(this.bar0, 0, n); } catch (e) { /* BAR0 мог съехать */ }
        }
        this.notifyMode();
      } else if (i === D.XRES || i === D.YRES) this.notifyMode();
    }

    // vbe_fixup_regs (vga.c:556): клампы глубины/ширины, linelength, maxy.
    fixup() {
      if (!this.enabled) return;
      const r = this.regs;
      let bits;
      switch (r[D.BPP]) {
        case 4: case 8: case 16: case 24: case 32: bits = r[D.BPP]; break;
        case 15: bits = 16; break;
        default: bits = r[D.BPP] = 8; break;
      }
      this.bits = bits;
      let x = r[D.XRES] & ~7;
      if (x === 0) x = 8;
      if (x > MAX_X) x = MAX_X;
      r[D.XRES] = x;
      let vw = r[D.VW] & ~7;
      if (vw > MAX_X) vw = MAX_X;
      if (vw < x) vw = x;
      r[D.VW] = vw;
      let lo = Math.floor(vw * bits / 8);
      lo = (lo + 3) & ~3;
      if (lo === 0) lo = 4;
      const maxy = Math.floor(VRAM / lo);
      let y = r[D.YRES];
      if (y === 0) y = 1;
      if (y > maxy) y = maxy;
      if (y > MAX_Y) y = MAX_Y;
      r[D.YRES] = y;
      r[D.VH] = maxy;
      this.lineOffset = lo;
      r[D.BANK] &= this.bankMask;
      if (r[D.YOFF] * lo + Math.floor(r[D.XOFF] * bits / 8) >= VRAM) { r[D.XOFF] = 0; r[D.YOFF] = 0; }
    }

    /* ---------------- legacy-порты ---------------- */
    // DISPI 0x1CE (index) / 0x1D0 (data) — vga.c vbe_portio_list.
    indexWrite(val) { this.dispiIndex = val & 0xff; }
    dataRead(w) {
      const v = this.dispiRead(this.dispiIndex);
      return w === 1 ? v & 0xff : v & 0xffff;
    }
    dataWrite(val) { this.dispiWrite(this.dispiIndex, val); }

    // 0x3B0..0x3DF: минимум состояния (палитра/DAC в 32-битных GOP-режимах не участвует).
    portRead(port) {
      switch (port) {
        case 0x3c0: this.attrFF = 0; return this.attrIdx;
        case 0x3c2: return this.misc;
        case 0x3c4: return this.seqIdx;
        case 0x3d4: return this.crtcIdx;
        case 0x3ce: return this.grIdx;
        case 0x3da: return 0x00;                  // INPUT_STATUS_1 — гость сбрасывает значение
        default: return 0;
      }
    }
    portWrite(port, val) {
      switch (port) {
        case 0x3c0:
          if (this.attrFF === 0) { this.attrIdx = val & 0x1f; this.attrFF = 1; }
          else this.attrFF = 0;                   // данные атрибутного контроллера — игнор
          break;
        case 0x3c2: this.misc = val; break;
        case 0x3c3: this.attrFF = 0; break;       // reset flip-flop
        case 0x3c4: this.seqIdx = val & 0x07; break;
        case 0x3c6: this.dacMask = val; break;    // DAC pixel mask
        case 0x3c8: this.palIdx = val; break;     // палитра: индекс записи
        case 0x3c9: this.palIdx = (this.palIdx + 1) & 0xff; break;  // байты RGB — игнор
        case 0x3d4: this.crtcIdx = val & 0x3f; break;
        case 0x3ce: this.grIdx = val & 0x0f; break;
        default: break;                           // остальные — принимаем и выбрасываем
      }
    }

    /* ---------------- вывод кадра в UI ---------------- */
    modeInfo() {
      if (!this.enabled || !this.lfb || this.bits !== 32 || this.bar0 < 0) return null;
      const w = this.regs[D.XRES], h = this.regs[D.YRES];
      if (!w || !h) return null;
      const start = (this.regs[D.BANK] << 16) +
                    this.regs[D.YOFF] * this.lineOffset + (this.regs[D.XOFF] << 2);
      return { w, h, lo: this.lineOffset, start: start % VRAM };
    }

    notifyMode() {
      const m = this.modeInfo();
      if (!this.onMode || !m) return;
      if (m.w !== this._mw || m.h !== this._mh) { this._mw = m.w; this._mh = m.h; this.onMode(m.w, m.h); }
    }

    /* Снимок кадра в RGBA (интерфейс как у gop.js: worker/app зовут takeSnapshot(force)).
       Грязь — fletcher32 по всему кадру (записи гостя идут прямо в память гостя,
       хуков нет; при 250 мс паузе скан 3 МБ ~1 мс — незаметно). */
    takeSnapshot(force) {
      const m = this.modeInfo();
      if (!m) return null;
      const { w, h, lo, start } = m;
      const need = w * h * 4;
      if (!this._scratch || this._scratch.length < need) {
        this._scratch = new Uint8Array(need);
        this._su32 = new Uint32Array(this._scratch.buffer);
      }
      const sc = this._scratch, rowBytes = w * 4;
      let s1 = 0, s2 = 0;
      for (let y = 0; y < h; y++) {
        const rowOff = start + y * lo;
        let len = rowBytes;
        if (rowOff + len > VRAM) len = Math.max(0, VRAM - rowOff);
        const dst = y * rowBytes;
        if (len > 0) sc.set(this.mem.readBytes(this.bar0 + rowOff, len), dst);
        if (len < rowBytes) sc.fill(0, dst + len, dst + rowBytes);
      }
      // fletcher32-сумма по всем u32 кадра (пиксельные записи гостя произвольны)
      const suAll = this._su32, nw = (w * h) >> 0;
      for (let i = 0; i < nw; i++) { s1 = (s1 + suAll[i]) | 0; s2 = (s2 + s1) | 0; }
      const ck = (s1 ^ s2) | 0;
      if (!force && ck === this._ck && w === this._sw && h === this._sh) return null;
      this._ck = ck; this._sw = w; this._sh = h;
      const out = new Uint8ClampedArray(need);
      const o32 = new Uint32Array(out.buffer), su = this._su32;
      const n = w * h;
      // гость пишет u32 0x00RRGGBB (байты B,G,R,X) -> RGBA (R,G,B,255)
      for (let i = 0; i < n; i++) {
        const p = su[i];
        o32[i] = ((p & 0xff) << 16) | (p & 0xff00) | ((p >>> 16) & 0xff) | 0xff000000;
      }
      return { w, h, buf: out };
    }
  }

  global.Vga = { Vga };
  if (typeof module !== 'undefined' && module.exports) module.exports = { Vga };
})(typeof window !== 'undefined' ? window : globalThis);
