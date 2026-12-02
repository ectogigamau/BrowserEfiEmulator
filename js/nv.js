/* js/nv.js — сохранение NV-области флэш-девайса (переменные + FTW) между запусками.
 *
 * В FD (BaseAddress 0x102000000, EmulatorPkg.fdf) после FvRecovery (0x0..0xC80000)
 * идут: 0xC80000 переменные (0xC000), 0xC8C000 журнал событий (0x2000),
 * 0xC8E000 FTW working (0x2000), 0xC90000 FTW spare (0x10000).
 * Гость пишет в них напрямую (FVB поверх отображённого FD), поэтому для
 * «долговечных» переменных достаточно периодически снимать слепок области
 * в localStorage и восстанавливать его до загрузки FD в память гостя.
 */
(function (global) {
  'use strict';

  const NV_FD_OFFSET = 0xC80000;   // смещение NV-области внутри FD
  const NV_SIZE = 0x20000;         // 0xCA0000 - 0xC80000
  const DEFAULT_KEY = 'emulatorhtml-nv';

  class NvStore {
    constructor(key = DEFAULT_KEY) {
      this.key = key;
    }
    available() {
      try { return typeof localStorage !== 'undefined' && localStorage !== null; }
      catch (e) { return false; }
    }
    /* слепок NV-области памяти гостя -> localStorage */
    save(mem, fdBase) {
      if (!this.available()) return false;
      return this.saveBytes(mem.readBytes(fdBase + NV_FD_OFFSET, NV_SIZE));
    }
    /* готовый байтовый слепок -> localStorage (для обмена с Web Worker) */
    saveBytes(u8) {
      if (!this.available() || !u8 || !u8.length) return false;
      let s = '';
      const CH = 0x8000;
      for (let i = 0; i < u8.length; i += CH) s += String.fromCharCode.apply(null, u8.subarray(i, i + CH));
      localStorage.setItem(this.key, btoa(s));
      return true;
    }
    /* localStorage -> Uint8Array (или null) */
    loadBytes() {
      if (!this.available()) return null;
      const s = localStorage.getItem(this.key);
      if (!s) return null;
      try {
        const bin = atob(s);
        const b = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i) & 0xff;
        return b;
      } catch (e) { return null; }
    }
    /* localStorage -> память гостя (вызывать ДО записи FD, или поверх него) */
    load(mem, fdBase) {
      if (!this.available()) return false;
      const s = localStorage.getItem(this.key);
      if (!s) return false;
      try {
        const bin = atob(s);
        const b = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i) & 0xff;
        mem.writeBytes(fdBase + NV_FD_OFFSET, b.subarray(0, Math.min(b.length, NV_SIZE)));
        return true;
      } catch (e) { return false; }
    }
    clear() { if (this.available()) localStorage.removeItem(this.key); }
    /* размер сохранённого слепка в байтах (0 — нет сохранённого) */
    savedSize() {
      if (!this.available()) return 0;
      const s = localStorage.getItem(this.key);
      if (!s) return 0;
      try { return atob(s).length; } catch (e) { return 0; }
    }
  }

  const Api = { NvStore, NV_FD_OFFSET, NV_SIZE };
  global.Nv = Api;
  if (typeof module !== 'undefined' && module.exports) module.exports = Api;
})(typeof window !== 'undefined' ? window : globalThis);
