/* js/memory.js
 * Память гостя: разрежённая карта страниц 4 КБ + описание областей + перехват доступа.
 * Все адреса — числа JS (точны до 2^53, нам хватает: адресное пространство EmulatorPkg ~ 0x1_0300_0000).
 * 64-битные значения при чтении возвращаются как BigInt, при записи принимаются BigInt или number.
 */
'use strict';

const PAGE_SHIFT = 12;
const PAGE_SIZE = 1 << PAGE_SHIFT;
const PAGE_MASK = PAGE_SIZE - 1;
const PMAP_BITS = 19;                          // direct-mapped кэш страниц (см. _rec); 512K слотов — рабочий набор ~53K страниц, коэффициент 0.1
const PMASK = (1 << PMAP_BITS) - 1;

/** Ошибка доступа гостя к памяти (нереализованный адрес и т.п.). */
class GuestFault extends Error {
  constructor(msg, info) {
    super(msg);
    this.name = 'GuestFault';
    this.info = info || {};
  }
}

class Memory {
  constructor() {
    this.pages = new Map();   // номер страницы -> Uint8Array(4096)
    this._pmap = new Array(1 << PMAP_BITS).fill(null);   // direct-mapped кэш rec (тест по rec._num)
    this.regions = [];        // { base, size, name, kind } kind: ram|rom|reserved|mmio
    this.hooks = [];          // { base, size, name, onRead, onWrite }
    this.arenas = [];         // { base, cursor, end, name } — bump-аллокаторы
    this.faults = [];
    this.strict = true;       // кидать исключение при доступе вне отображённых областей
    // Кэш последней страницы: последовательные доступы (выдача кода, стек) почти
    // всегда в пределах одной страницы — экономим Map.get на каждом обращении.
    this._lastNum = -1;
    this._lastRec = null;
    this.onCodeInvalidate = null; // (num) -> сброс кэша декодирования CPU для страницы
  }

  /* ------------------------------ области ------------------------------ */

  addRegion(base, size, name, kind = 'ram') {
    this.regions.push({ base, size, name, kind });
    this.regions.sort((a, b) => a.base - b.base);
  }

  findRegion(addr) {
    for (const r of this.regions) if (addr >= r.base && addr < r.base + r.size) return r;
    return null;
  }

  hookRegion(base, size, name, onRead, onWrite) {
    this.hooks.push({ base, size, name, onRead, onWrite });
  }

  findHook(addr) {
    for (const h of this.hooks) if (addr >= h.base && addr < h.base + h.size) return h;
    return null;
  }

  /* ------------------------------ страницы ------------------------------ */
  /* Запись страницы: { u8, dv, hasCode }. DataView даёт 16/32/64-битные доступы
     одной операцией вместо байтового цикла со сдвигами (в т.ч. BigInt для u64). */

  _mkRec(num) {
    const u8 = new Uint8Array(PAGE_SIZE);
    return { u8, dv: new DataView(u8.buffer), hasCode: false, _num: num };
  }

  /** Внутренний: запись страницы по адресу (ленивое выделение + кэш последней).
   *  _pmap — direct-mapped кэш (массив + числовой тег): горячий путь load/store
   *  идёт через него (~5нс) вместо Map.get (~40нс на карте в десятки тысяч
   *  страниц). Страницы из pages никогда не удаляются, инвалидировать не нужно. */
  _rec(addr, write) {
    const num = Math.floor(addr / PAGE_SIZE);
    if (num === this._lastNum) return this._lastRec;
    const pc = this._pmap[num & PMASK];
    if (pc !== null && pc._num === num) { this._lastNum = num; this._lastRec = pc; return pc; }
    let rec = this.pages.get(num);
    if (rec === undefined) {
      const reg = this.findRegion(addr);
      if (!reg && this.strict) {
        const f = new GuestFault(
          `Unmapped memory access: 0x${addr.toString(16)} (${write ? 'write' : 'read'})`,
          { addr, write });
        this.faults.push(f);
        throw f;
      }
      rec = this._mkRec(num);
      this.pages.set(num, rec);
    }
    this._pmap[num & PMASK] = rec;
    this._lastNum = num;
    this._lastRec = rec;
    return rec;
  }

  /** Байтовый вид страницы (для блоков ниже и совместимости). */
  page(addr, write) { return this._rec(addr, !!write).u8; }

  /* ---- инвалидация кэша декодирования CPU: пометка страниц с кодом ---- */

  /** CPU вызывает при помещении декода в кэш: страница помечается «содержит код». */
  markCodePage(num) {
    const rec = this.pages.get(num);
    if (rec && !rec.hasCode) rec.hasCode = true;
  }

  _cpInval(rec, num) {
    rec.hasCode = false;
    if (this.onCodeInvalidate) this.onCodeInvalidate(num);
  }

  /** Выделить (занулить) страницы диапазона без проверки областей. */
  ensure(base, size) {
    // ВАЖНО: не использовать битовые операторы над base (>2^32 обрезаются до int32)!
    const first = Math.floor(base / PAGE_SIZE) * PAGE_SIZE;
    for (let a = first; a < base + size; a += PAGE_SIZE) {
      const num = (a - (a % PAGE_SIZE)) / PAGE_SIZE;
      if (!this.pages.has(num)) {
        const rec = this._mkRec(num);
        this.pages.set(num, rec);
        this._pmap[num & PMASK] = rec;
      }
    }
  }

  /* ------------------------------ доступ ------------------------------ */

  /** Общий путь доступа через границу страницы (сохраняет hook-семантику). */
  _crossRead(a, size) {
    let v = 0;
    for (let i = size - 1; i >= 0; i--) v = v * 256 + this.read(a + i, 1);
    return v >>> 0;
  }

  /** Прочитать size (1,2,4,8) байт little-endian -> number (для 8 байт -> BigInt). */
  read(addr, size) {
    if (size === 8) return this.readU64(addr);
    if (this.hooks.length !== 0) {
      const h = this.findHook(addr);
      if (h && h.onRead) return h.onRead(addr, size);
    }
    const rec = this._rec(addr, false);
    const off = addr & PAGE_MASK;
    if (off + size <= PAGE_SIZE) {
      if (size === 1) return rec.u8[off];
      if (size === 2) return rec.dv.getUint16(off, true);
      return rec.dv.getUint32(off, true);
    }
    return this._crossRead(addr, size);
  }

  write(addr, size, value) {
    if (size === 8) { this.writeU64(addr, value); return; }
    if (this.hooks.length !== 0) {
      const h = this.findHook(addr);
      if (h && h.onWrite) { h.onWrite(addr, size, value); return; }
    }
    const rec = this._rec(addr, true);
    if (rec.hasCode) this._cpInval(rec, Math.floor(addr / PAGE_SIZE));
    const off = addr & PAGE_MASK;
    if (off + size <= PAGE_SIZE) {
      if (size === 1) { rec.u8[off] = value & 0xff; return; }
      if (size === 2) { rec.dv.setUint16(off, value, true); return; }
      rec.dv.setUint32(off, value, true);
      return;
    }
    for (let i = 0; i < size; i++) this.write(addr + i, 1, (value >>> (8 * i)) & 0xff);
  }

  readU8(a) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onRead) return h.onRead(a, 1);
    }
    return this._rec(a, false).u8[a & PAGE_MASK];
  }
  readU16(a) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onRead) return h.onRead(a, 2);
    }
    const rec = this._rec(a, false);
    const off = a & PAGE_MASK;
    if (off + 2 <= PAGE_SIZE) return rec.dv.getUint16(off, true);
    return this._crossRead(a, 2);
  }
  readU32(a) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onRead) return h.onRead(a, 4);
    }
    const rec = this._rec(a, false);
    const off = a & PAGE_MASK;
    if (off + 4 <= PAGE_SIZE) return rec.dv.getUint32(off, true);
    return this._crossRead(a, 4);
  }
  readI8(a) { return (this.read(a, 1) << 24) >> 24; }
  readI16(a) { return (this.read(a, 2) << 16) >> 16; }
  readI32(a) { return this.read(a, 4) | 0; }

  writeU8(a, v) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onWrite) { h.onWrite(a, 1, v); return; }
    }
    const rec = this._rec(a, true);
    if (rec.hasCode) this._cpInval(rec, Math.floor(a / PAGE_SIZE));
    rec.u8[a & PAGE_MASK] = v & 0xff;
  }
  writeU16(a, v) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onWrite) { h.onWrite(a, 2, v); return; }
    }
    const rec = this._rec(a, true);
    if (rec.hasCode) this._cpInval(rec, Math.floor(a / PAGE_SIZE));
    const off = a & PAGE_MASK;
    if (off + 2 <= PAGE_SIZE) { rec.dv.setUint16(off, v, true); return; }
    for (let i = 0; i < 2; i++) this.writeU8(a + i, (v >>> (8 * i)) & 0xff);
  }
  writeU32(a, v) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onWrite) { h.onWrite(a, 4, v); return; }
    }
    const rec = this._rec(a, true);
    if (rec.hasCode) this._cpInval(rec, Math.floor(a / PAGE_SIZE));
    const off = a & PAGE_MASK;
    if (off + 4 <= PAGE_SIZE) { rec.dv.setUint32(off, v, true); return; }
    for (let i = 0; i < 4; i++) this.writeU8(a + i, (v >>> (8 * i)) & 0xff);
  }

  readU64(a) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onRead) { const v = h.onRead(a, 8); return typeof v === 'bigint' ? v : BigInt(v >>> 0); }
    }
    const rec = this._rec(a, false);
    const off = a & PAGE_MASK;
    if (off + 8 <= PAGE_SIZE) return rec.dv.getBigUint64(off, true);
    let v = 0n;
    for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(this.readU8(a + i));
    return v;
  }

  writeU64(a, value) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onWrite) { h.onWrite(a, 8, value); return; }
    }
    const rec = this._rec(a, true);
    if (rec.hasCode) this._cpInval(rec, Math.floor(a / PAGE_SIZE));
    const v = typeof value === 'bigint' ? value : BigInt(value >>> 0);
    const off = a & PAGE_MASK;
    if (off + 8 <= PAGE_SIZE) { rec.dv.setBigUint64(off, v, true); return; }
    for (let i = 7; i >= 0; i--) this.writeU8(a + i, Number((v >> BigInt(8 * i)) & 0xffn));
  }

  /* 64-бит как пара 32-битных Number (lo по адресу a): горячий путь CPU без
     BigInt. Одна проверка _rec на оба слова; пересечение страницы — через
     readU32/writeU32 (они пересечения уже умеют). */
  readPair(a, out) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onRead) {
        const v = h.onRead(a, 8);
        const bv = typeof v === 'bigint' ? v : BigInt(v >>> 0);
        out[0] = Number(bv & 0xffffffffn); out[1] = Number(bv >> 32n); return out;
      }
    }
    const rec = this._rec(a, false);
    const off = a & PAGE_MASK;
    if (off + 4 <= PAGE_SIZE) {
      out[0] = rec.dv.getUint32(off, true);
      out[1] = off + 8 <= PAGE_SIZE ? rec.dv.getUint32(off + 4, true) : (this.readU32(a + 4) >>> 0);
      return out;
    }
    out[0] = this.readU32(a) >>> 0;
    out[1] = this.readU32(a + 4) >>> 0;
    return out;
  }

  writePair(a, lo, hi) {
    if (this.hooks.length !== 0) {
      const h = this.findHook(a);
      if (h && h.onWrite) { h.onWrite(a, 8, (BigInt(hi >>> 0) << 32n) | BigInt(lo >>> 0)); return; }
    }
    const rec = this._rec(a, true);
    if (rec.hasCode) this._cpInval(rec, Math.floor(a / PAGE_SIZE));
    const off = a & PAGE_MASK;
    if (off + 4 <= PAGE_SIZE) {
      rec.dv.setUint32(off, lo >>> 0, true);
      if (off + 8 <= PAGE_SIZE) rec.dv.setUint32(off + 4, hi >>> 0, true);
      else this.writeU32(a + 4, hi >>> 0);
      return;
    }
    this.writeU32(a, lo >>> 0);
    this.writeU32(a + 4, hi >>> 0);
  }

  /** Указатель (x64) как обычное число. */
  readPtr(a) { return Number(this.readU64(a) & 0xfffffffffffffn); }
  writePtr(a, v) { this.writeU64(a, typeof v === 'bigint' ? v : BigInt(v)); }

  /* ------------------------------ блоки ------------------------------ */

  readBytes(addr, len) {
    const out = new Uint8Array(len);
    return this.readInto(addr, len, out);
  }

  /** Байты в готовый буфер (без аллокации); dst длиннее len — старшие не трогает. */
  readInto(addr, len, out, outOff = 0) {
    let done = 0;
    while (done < len) {
      const rec = this._rec(addr + done, false);
      const off = (addr + done) & PAGE_MASK;
      const n = Math.min(len - done, PAGE_SIZE - off);
      out.set(rec.u8.subarray(off, off + n), outOff + done);
      done += n;
    }
    return out;
  }

  writeBytes(addr, data, srcOff = 0, len = data.length - srcOff) {
    if (typeof data.subarray !== 'function') data = Uint8Array.from(data); //plain Array -> typed
    let done = 0;
    while (done < len) {
      const rec = this._rec(addr + done, true);
      if (rec.hasCode) this._cpInval(rec, Math.floor((addr + done) / PAGE_SIZE));
      const off = (addr + done) & PAGE_MASK;
      const n = Math.min(len - done, PAGE_SIZE - off);
      rec.u8.set(data.subarray(srcOff + done, srcOff + done + n), off);
      done += n;
    }
  }

  copyMem(dst, src, len) {
    this.writeBytes(dst, this.readBytes(src, len));
  }

  fillMem(addr, byte, len) {
    let done = 0;
    while (done < len) {
      const rec = this._rec(addr + done, true);
      if (rec.hasCode) this._cpInval(rec, Math.floor((addr + done) / PAGE_SIZE));
      const off = (addr + done) & PAGE_MASK;
      const n = Math.min(len - done, PAGE_SIZE - off);
      rec.u8.fill(byte & 0xff, off, off + n);
      done += n;
    }
  }

  /** CHAR8* (ASCII, завершается 0). */
  readAsciiZ(addr, maxLen = 4096) {
    let s = '';
    for (let i = 0; i < maxLen; i++) {
      const c = this.readU8(addr + i);
      if (c === 0) break;
      s += String.fromCharCode(c);
    }
    return s;
  }

  /** CHAR16* (UTF-16LE, завершается 0). */
  readWcsZ(addr, maxLen = 4096) {
    let s = '';
    for (let i = 0; i < maxLen; i++) {
      const c = this.readU16(addr + i * 2);
      if (c === 0) break;
      s += String.fromCharCode(c);
    }
    return s;
  }

  writeAsciiZ(addr, str) {
    for (let i = 0; i < str.length; i++) this.writeU8(addr + i, str.charCodeAt(i) & 0xff);
    this.writeU8(addr + str.length, 0);
    return addr + str.length + 1;
  }

  writeWcsZ(addr, str) {
    for (let i = 0; i < str.length; i++) this.writeU16(addr + i * 2, str.charCodeAt(i));
    this.writeU16(addr + str.length * 2, 0);
    return addr + str.length * 2 + 2;
  }

  /* ------------------------------ аллокатор ------------------------------ */

  addArena(base, size, name) {
    this.arenas.push({ base, cursor: base, end: base + size, name });
    this.addRegion(base, size, name, 'ram');
  }

  /** Выделить memory-like блок (выравнивание — степень 2). */
  alloc(size, align = 16, name = '') {
    for (const a of this.arenas) {
      const p = (a.cursor + (align - 1)) & ~(align - 1);
      if (p + size <= a.end) {
        a.cursor = p + size;
        this.ensure(p, size);
        if (name) this.addRegion(p, size, name, 'alloc');
        return p;
      }
    }
    throw new GuestFault(`Out of memory: requested 0x${size.toString(16)} (align ${align})`, { size });
  }

  /** Сколько осталось во всех аренах. */
  freeSpace() {
    return this.arenas.reduce((s, a) => s + Math.max(0, a.end - a.cursor), 0);
  }

  /** Сводка для вкладки «Карта памяти». */
  summary() {
    return {
      regions: this.regions.slice().sort((a, b) => a.base - b.base),
      pagesUsed: this.pages.size,
      bytesUsed: this.pages.size * PAGE_SIZE,
      arenas: this.arenas.map((a) => ({ ...a, used: a.cursor - a.base })),
    };
  }
}

if (typeof globalThis !== 'undefined') {
  globalThis.Memory = Memory;
  globalThis.GuestFault = GuestFault;
}
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { Memory, GuestFault, PAGE_SHIFT, PAGE_SIZE, PAGE_MASK };
}
