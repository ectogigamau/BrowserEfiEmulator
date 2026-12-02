/* js/x86.js — интерпретатор x86-64 (long mode) для запуска реальных EFI-модулей.

 Подмножество, достаточное для кода MSVC/GCC, собранного для EmulatorPkg X64:
   * GPR rax..r15 (BigInt 64-bit), RIP, RFLAGS-флаги (CF/PF/AF/ZF/SF/DF/OF), FS/GS-базы
   * complete 1-byte карта + 0x0F-карта: alu, mov, lea, xchg, movzx/movsx, push/pop,
     imul, inc/dec, neg/not, shifts/rotates, bt/bts/btr/btc, bsf/bsr, bswap,
     jmp/jcc/call/ret/loop, setcc/cmovcc, cqo/cdq, leave, int, syscall(хук)
   * string ops с rep/repe/repne: movs/stos/scas/lods
   * lock-префикс: атомарность не нужна (однопоточно) — исполняем как обычную RMW
   * IN/OUT -> hooks.io(); CPUID/RDTSC/RDRAND -> hooks; HLT -> останов
   * SSE2 подмножество: movaps/movups/movapd/movq/movd/movdqa/movdqu, movsd/movss,
     pxor/xorps/xorpd/pand/pandn/por/pxor, paddb..paddq/psub*, pcmpeqd, pshufd/pshuflw,
     punpck*, addsd/subsd/mulsd/divsd/addss..., comisd/ucomisd, cvtsi2sd/cvttsd2si/
     cvtsd2ss/cvtss2sd/cvtsd2si, ldmxcsr/stmxcsr (nop), movntdq/movnti, lfence/sfence/mfence
 Не поддерживается (бросает UnsupportedOpcode с дампом): MMX-регистры, x87, AVX,
   32-битный protected mode, сегментная запись, cr/др. кроме MOV CR8/CR0-чтения.

 Все 64-битные значения GPR — BigInt; флаги — числа 0/1.
 API:
   const cpu = new Cpu(mem, { hooks });
   cpu.setRip(addr); cpu.run(maxInstr) -> { reason, rip, count }
   cpu.step() -> false|reason string
   cpu.hooks = { io(port,width,value,isWrite)->value, exec(rip,cpu)->bool, hlt(cpu),
                 cpuid(cpu), rdtsc(cpu), unsupported(cpu,detail) }   // width — байты (1/2/4/8)
   cpu.addExecHook(addr, fn(rip,cpu)) / removeExecHook(addr) — хук только на
     совпадении RIP (дешевле глобального exec, который зовётся на каждой инструкции)
*/
(function (global) {
  'use strict';

  const MASK = [0xffn, 0xffffn, 0xffffffffn, 0xffffffffffffffffn];
  const MASK128 = (1n << 128n) - 1n;
  const SZ = [8, 16, 32, 64];                     // по индексу size-code (0..3)
  const trunc = (v, i) => v & MASK[i];
  const SIGN = [0x80n, 0x8000n, 0x80000000n, 0x8000000000000000n];
  function signed(v, i) {                          // BigInt -> знаковое
    const m = MASK[i]; v &= m;
    return (v & SIGN[i]) ? v - (m + 1n) : v;
  }
  const u = (n) => BigInt(n);
  const alignUp = (v, a) => (v + a - 1) & ~(a - 1);
  const h2 = (n) => (n & 0xff).toString(16).toUpperCase().padStart(2, '0');
  const MAX_REP = 0x4000000;                       // предохранитель для rep-строк
  /* Кэш декодирования (replay сырых байтов): direct-mapped, 32K слотов × 16 Б.
     На КАЖДОМ шаге поток инструкции целиком заполняется в слот (промах —
     сплошной копир из страницы памяти до её границы, <= 16 Б; хит — байты уже
     лежат в слоте), после чего выборка f8/f16/f32/f64 идёт ОДНИМ путём из
     icBytes без двойных веток и захвата байтов. Чтение за пределы заполненного
     (_fp >= _fmax) — холодный fallback из памяти (такая инструкция не кэшируется).
     Инвалидация: memory.js вызывает onCodeInvalidate(num) при записи в страницу,
     помеченную markCodePage (самомодификация/загрузка модулей). */
  const IC_BITS = 15;
  const IC_SIZE = 1 << IC_BITS, IC_MASK = IC_SIZE - 1;
  /* Хеш ПОЛНОГО адреса (мульт. свёртка Хугена): раньше использовалось (a >>> 4),
     из-за чего все инструкции внутри одного 16-байтного блока коллидили в один
     слот и вытесняли друг друга — кэш почти не попадал. */
  const icHash = (a) => {
    const x = (a ^ ((a / 4294967296) | 0)) >>> 0;
    return (Math.imul(x, 2654435761) >>> 17) & IC_MASK;
  };
  /* Таблица префиксов: 0 — не префикс (выход из цикла за 1 чтение), иначе код
     применения: 1=REX, 2=66, 3=67, 4=F2, 5=F3, 6=F0, 7=сегментный. */
  const PFX = new Uint8Array(256);
  for (let i = 0x40; i <= 0x4f; i++) PFX[i] = 1;
  PFX[0x66] = 2; PFX[0x67] = 3; PFX[0xf2] = 4; PFX[0xf3] = 5; PFX[0xf0] = 6;
  PFX[0x2e] = 7; PFX[0x36] = 7; PFX[0x3e] = 7; PFX[0x26] = 7; PFX[0x64] = 7; PFX[0x65] = 7;
  /* Доступ к lane-элементам XMM: [размер, getter, setter, «все биты 1»]. */
  const LANE = {
    u8: [1, (d, o) => d.getUint8(o), (d, o, v) => d.setUint8(o, v), 0xff],
    i8: [1, (d, o) => d.getInt8(o), (d, o, v) => d.setInt8(o, v), 0xff],
    u16: [2, (d, o) => d.getUint16(o, true), (d, o, v) => d.setUint16(o, v, true), 0xffff],
    i16: [2, (d, o) => d.getInt16(o, true), (d, o, v) => d.setInt16(o, v, true), 0xffff],
    u32: [4, (d, o) => d.getUint32(o, true), (d, o, v) => d.setUint32(o, v, true), 0xffffffff],
    i32: [4, (d, o) => d.getInt32(o, true), (d, o, v) => d.setInt32(o, v, true), 0xffffffff],
    u64: [8, (d, o) => d.getBigUint64(o, true), (d, o, v) => d.setBigUint64(o, v, true), 0xffffffffffffffffn],
    i64: [8, (d, o) => d.getBigInt64(o, true), (d, o, v) => d.setBigInt64(o, v, true), 0xffffffffffffffffn],
    f32: [4, (d, o) => d.getFloat32(o, true), (d, o, v) => d.setFloat32(o, v, true), 0xffffffff],
    f64: [8, (d, o) => d.getFloat64(o, true), (d, o, v) => d.setFloat64(o, v, true), 0xffffffffffffffffn],
  };

  /* ---------- 64-бит как пара 32-битных Number (lo, hi): горячее ядро ----------
     Хранение GPR: rLo/rHi (Uint32Array(16)). BigInt-API (g/setG/g32/g16/g8,
     именованные доступоры, фасад r) остаётся слоем совместимости для внешнего
     кода (pei/host/monitor) и холодных путей; внутренний код интерпретатора
     обязан работать через rLo/rHi и числовые хелперы (*N / *P), не трогая cpu.r. */
  const TWO32 = 4294967296;
  const TWO32N = 4294967296n;
  const MASKN = [0xff, 0xffff, 0xffffffff, 0xffffffff];
  const SIGNN = [0x80, 0x8000, 0x80000000, 0x80000000];
  const PF8 = (() => {                                 // 1 = чётность младшего байта
    const t = new Uint8Array(256);
    for (let i = 0; i < 256; i++) { let x = i, p = 1; while (x) { p ^= x & 1; x >>>= 1; } t[i] = p; }
    return t;
  })();
  function pairInto(b, out) {                          // BigInt -> [lo, hi] (64-бит)
    b = BigInt.asUintN(64, b);
    out[0] = Number(b & 0xffffffffn); out[1] = Number(b >> 32n); return out;
  }
  function numInto(v, out) {                           // Number -> [lo, hi] mod 2^64
    v = Number(v);
    if (!Number.isFinite(v)) { out[0] = 0; out[1] = 0; return out; }
    v = v % 18446744073709551616; if (v < 0) v += 18446744073709551616;
    out[0] = Math.floor(v % TWO32); out[1] = Math.floor(v / TWO32); return out;
  }
  function splitInto(v, out) { return typeof v === 'bigint' ? pairInto(v, out) : numInto(v, out); }
  function nv32(v) { return typeof v === 'bigint' ? Number(v & 0xffffffffn) : v >>> 0; }

  /* Фасад this.r: массивоподобный BigInt-представитель rLo/rHi (Proxy поверх
     cpu). Индексы 0..15 -> BigInt; length -> 16; slice/map/for-of работают через
     Array.prototype (вызов с this=фасад). Присваивания принимают Number/BigInt. */
  function makeRegFacade(cpu) {
    const tmp = new Uint32Array(2);
    const KEYS = [];
    for (let i = 0; i < 16; i++) KEYS.push(String(i));
    const big = (t, i) => (BigInt(t.rHi[i]) << 32n) | BigInt(t.rLo[i]);
    const isIdx = (k) => {
      if (typeof k !== 'string' || k === '') return -1;
      const n = +k;
      return Number.isInteger(n) && n >= 0 && n < 16 ? n : -1;
    };
    return new Proxy(cpu, {
      get(t, k) {
        if (k === Symbol.iterator) {
          return function* () { for (let i = 0; i < 16; i++) yield big(t, i); };
        }
        const i = isIdx(k);
        if (i >= 0) return big(t, i);
        if (k === 'length') return 16;
        const v = t[k];
        return v === undefined ? Array.prototype[k] : v;   // методы массива — без bind (нужен this=фасад)
      },
      set(t, k, v) {
        if (k === 'length') return true;
        const i = isIdx(k);
        if (i >= 0) { splitInto(v, tmp); t.rLo[i] = tmp[0]; t.rHi[i] = tmp[1]; return true; }
        t[k] = v; return true;
      },
      has(t, k) { const i = isIdx(k); return i >= 0 ? true : k in t; },
      ownKeys(t) { return KEYS.concat(Object.keys(t)); },
      getOwnPropertyDescriptor(t, k) {
        const i = isIdx(k);
        if (i >= 0) return { value: big(t, i), writable: true, enumerable: true, configurable: true };
        if (k === 'length') return { value: 16, writable: true, enumerable: false, configurable: true };
        return Object.getOwnPropertyDescriptor(t, k);
      },
    });
  }

  let CRC32T = null;
  function crc32cTable() {                                  // CRC32C (полином Кастаньоли 0x82F63B78)
    if (!CRC32T) {
      CRC32T = new Uint32Array(256);
      for (let i = 0; i < 256; i++) {
        let c = i;
        for (let k = 0; k < 8; k++) c = (c & 1) ? (0x82f63b78 ^ (c >>> 1)) : (c >>> 1);
        CRC32T[i] = c >>> 0;
      }
    }
    return CRC32T;
  }

  class UnsupportedOpcode extends Error {
    constructor(msg, detail) { super(msg); this.name = 'UnsupportedOpcode'; this.detail = detail || {}; }
  }
  class CpuHalt extends Error { constructor(r) { super('halt: ' + r); this.name = 'CpuHalt'; this.reason = r; } }

  /* ------------------------------- CPU ---------------------------------- */
  class Cpu {
    constructor(mem, opts = {}) {
      this.mem = mem;
      this.rLo = new Uint32Array(16);                 // GPR: младшие 32 бита
      this.rHi = new Uint32Array(16);                 // GPR: старшие 32 бита
      this.r = makeRegFacade(this);                   // BigInt-контракт наружу
      this._p2 = new Uint32Array(2);                  // scratch: загруженная пара
      this._rl = 0; this._rh = 0;                     // scratch: результат *P
      this._pl = 0; this._ph = 0;                     // scratch: pa/ps (адрес/стек)
      this._ml = 0; this._mh = 0;                     // scratch: операнд-пара (loadP)
      this.rip = 0;                                // число (адресное пространство < 2^53) — быстрая выборка
      this.flags = { cf: 0, pf: 0, af: 0, zf: 0, sf: 0, df: 0, of: 0, if: 1, rf: 1, iopl: 3 };
      this.fsBase = 0n; this.gsBase = 0n;
      this.xmm = [];                               // 16 x (ArrayBuffer 16 + DataView)
      for (let i = 0; i < 16; i++) {
        const ab = new ArrayBuffer(16);
        const xv = {
          ab, dv: new DataView(ab), u8: new Uint8Array(ab),
          bu64: new BigUint64Array(ab), b64: new BigInt64Array(ab),
          i32: new Int32Array(ab), f32: new Float32Array(ab), f64: new Float64Array(ab),
        };
        xv.u8._dv = xv.dv;                         // обратная ссылка: снять DataView с байтов источника
        this.xmm.push(xv);
      }
      this._scr16 = new Uint8Array(16);            // scratch источника SSE-операндов из памяти
      this._scr16._dv = this._scrDV = new DataView(this._scr16.buffer);
      this._snap16 = new Uint8Array(16);           // scratch снимка dst (ANDN/C2/C6/...)
      this._snap16._dv = this._snapDV = new DataView(this._snap16.buffer);
      this._tmp16 = new Uint8Array(16);            // scratch результата (unpck/psShiftDQ/...)
      this._tmp16._dv = this._tmpDV = new DataView(this._tmp16.buffer);
      this.mxcsr = 0x1f80;
      this.cr8 = 0;
      this.hooks = opts.hooks || {};
      /* Горячий путь хуков: this._execHook — собственное поле (моноформное
       * чтение), синхронизируется аксессором свойства hooks.exec. Адресные
       * хуки (addExecHook) вызываются ТОЛЬКО на совпадении RIP: линейный scan
       * по Float64Array при <= 8 адресов, Map.get при большем числе. */
      this._execHook = typeof this.hooks.exec === 'function' ? this.hooks.exec : null;
      this._addrHooks = new Map();                 // rip -> fn(rip, cpu)
      this._addrFast = new Float64Array(0);
      this._hookMode = 0;                          // 0 — нет хуков вовсе
      {
        const cpu = this;
        Object.defineProperty(this.hooks, 'exec', {
          enumerable: true, configurable: true,
          get() { return cpu._execHook; },
          set(f) { cpu._execHook = typeof f === 'function' ? f : null; cpu._syncHooks(); }
        });
      }
      this._syncHooks();
      this.counter = 0;
      this.maxInstr = opts.maxInstr || 100000000;
      this.trace = opts.trace || null;             // fn(cpu, bytes, mnemonic)
      this.log = [];
      this.lastBytes = [];
      this.stopped = false;
      this.hostCalls = new Map();                  // адрес гостя -> {fn, name} (см. hostCall)
      this.probes = new Map();                     // адрес -> fn(cpu, target): наблюдение без вмешательства (см. probeCall)
      this._hcAny = false;                         // hostCall/probeCall регистрировались: JIT включает проверки в блоках
      /* Кэш декода (см. константы выше): per-CPU, чтобы движки не травили друг
       * друга тегами. На CPU в процессе обычно один. */
      this.icTag = new Float64Array(IC_SIZE); this.icTag.fill(-1);
      this.icBytes = new Uint8Array(IC_SIZE * 16);
      this.icDV = new DataView(this.icBytes.buffer);
      this.icPage = new Map();                     // номер страницы -> Set адресов кэша
      this.icNoCache = new Set();                  // страницы с патологическим трашингом слотов
      this._fb = 0; this._fp = 0; this._slot = -1; this._fmax = 0;
      /* Переиспользуемые scratch-объекты: modrm() и decode REX не аллоцируют
       * на каждую инструкцию. Результат modrm() живёт до следующего вызова —
       * ни один кейс не держит два ModRM одновременно (проверено grep'ом). */
      this._mr = { reg: 0, rm: 0, rmIsReg: false, addr: 0, addrBig: 0n };
      this._rex = { w: 0, r: 0, x: 0, b: 0 };
      this._noRex = { w: 0, r: 0, x: 0, b: 0 };   // тот же shape: monomorphic-чтения
      this.rex = this._noRex;
      if (mem && mem.markCodePage) mem.onCodeInvalidate = (num) => this.invalidatePage(num);
      /* JIT (js/jit.js): трансляция горячих блоков вызовами ЭТИХ ЖЕ хелперов.
       * Отключается optией new Cpu(mem, {jit:false}); в рантайме обходится
       * целиком при адресных хуках/trace (см. Jit.run); host-вызовы и пробники
       * проверяются в сгенерированном коде call/jmp (флаг _hcAny + сброс кэша
       * при первой регистрации), глобальный exec-хук — прологом блока, поэтому
       * движки с host-вызовами (EmulatorPkg) тоже идут JIT-ом. */
      this.jit = (global.Jit && opts.jit !== false) ? new global.Jit(this) : null;
      if (this.jit && mem) {
        const prev = mem.onCodeInvalidate;
        mem.onCodeInvalidate = (num) => { if (prev) prev(num); this.jit.invalidatePage(num); };
      }
    }

    /* ---------- доступ к регистрам (с учётом индексов 0..15) ---------- */
    /* Именованные доступоры rax..r15 (BigInt беззнаковые) — внешний контракт;
       внутренний горячий код использует rLo/rHi и числовые *N/*P ниже. */
    get rax() { return this.g(0); } set rax(v) { this.setG(0, v); }
    get rcx() { return this.g(1); } set rcx(v) { this.setG(1, v); }
    get rdx() { return this.g(2); } set rdx(v) { this.setG(2, v); }
    get rbx() { return this.g(3); } set rbx(v) { this.setG(3, v); }
    get rsp() { return this.g(4); } set rsp(v) { this.setG(4, v); }
    get rbp() { return this.g(5); } set rbp(v) { this.setG(5, v); }
    get rsi() { return this.g(6); } set rsi(v) { this.setG(6, v); }
    get rdi() { return this.g(7); } set rdi(v) { this.setG(7, v); }
    get r8() { return this.g(8); } set r8(v) { this.setG(8, v); }
    get r9() { return this.g(9); } set r9(v) { this.setG(9, v); }
    get r10() { return this.g(10); } set r10(v) { this.setG(10, v); }
    get r11() { return this.g(11); } set r11(v) { this.setG(11, v); }
    get r12() { return this.g(12); } set r12(v) { this.setG(12, v); }
    get r13() { return this.g(13); } set r13(v) { this.setG(13, v); }
    get r14() { return this.g(14); } set r14(v) { this.setG(14, v); }
    get r15() { return this.g(15); } set r15(v) { this.setG(15, v); }
    g(i) { i &= 15; return (BigInt(this.rHi[i]) << 32n) | BigInt(this.rLo[i]); }
    setG(i, v) { i &= 15; splitInto(v, this._p2); this.rLo[i] = this._p2[0]; this.rHi[i] = this._p2[1]; }
    gNum(i) { i &= 15; return this.rLo[i] + this.rHi[i] * TWO32; }   // точен для адресов < 2^53
    g32(i) { return BigInt(this.rLo[i & 15] >>> 0); }  // запись в r32 обнуляет старшие 32
    setG32(i, v) { i &= 15; this.rLo[i] = nv32(v); this.rHi[i] = 0; }
    g16(i) { return BigInt(this.rLo[i & 15] & 0xffff); }
    setG16(i, v) { i &= 15; this.rLo[i] = (this.rLo[i] & 0xffff0000) | (nv32(v) & 0xffff); }
    g8(i, high) {                                      // high: 4..7 = ah/ch/dh/bh (без REX)
      const j = (high ? i - 4 : i) & 15;
      return BigInt((this.rLo[j] >>> (high ? 8 : 0)) & 0xff);
    }
    setG8(i, v, high) {
      const j = (high ? i - 4 : i) & 15, x = nv32(v);
      if (high) this.rLo[j] = (this.rLo[j] & 0xffff00ff) | ((x & 0xff) << 8);
      else this.rLo[j] = (this.rLo[j] & 0xffffff00) | (x & 0xff);
    }
    /* Числовые доступоры операнда ширины i (0..3). Для i=3 значение — двойное
       приближение (>=2^53 неточно): только для адресов/отображения, не для арифметики. */
    regN(idx, i) {
      const lo = this.rLo[idx & 15];
      switch (i) {
        case 0: return (idx >= 4 && !this.hasRex) ? (this.rLo[(idx - 4) & 15] >>> 8) & 0xff : lo & 0xff;
        case 1: return lo & 0xffff;
        case 2: return lo;
        default: return lo + this.rHi[idx & 15] * TWO32;
      }
    }
    setRegN(idx, i, v) {
      idx &= 15;
      switch (i) {
        case 0: {
          if (idx >= 4 && !this.hasRex) { const j = (idx - 4) & 15; this.rLo[j] = (this.rLo[j] & 0xffff00ff) | (v & 0xff) << 8; }
          else this.rLo[idx] = (this.rLo[idx] & 0xffffff00) | (v & 0xff);
          break;
        }
        case 1: this.rLo[idx] = (this.rLo[idx] & 0xffff0000) | (v & 0xffff); break;
        case 2: this.rLo[idx] = nv32(v); this.rHi[idx] = 0; break;
        default: splitInto(v, this._p2); this.rLo[idx] = this._p2[0]; this.rHi[idx] = this._p2[1];
      }
    }

    /* ---------- флаговые хелперы ---------- */
    setZS(v, i) { this.flags.zf = (v & MASK[i]) === 0n ? 1 : 0; this.flags.sf = Number((v & SIGN[i]) !== 0n); }
    setPF(v) {
      let x = Number(v & 0xffn);
      x ^= x >> 4; x ^= x >> 2; x ^= x >> 1;
      this.flags.pf = (x & 1) === 0 ? 1 : 0;          // чётность -> PF=1
    }
    cond(c) {
      const f = this.flags;
      switch (c & 15) {
        case 0: return f.of === 1;      case 1: return f.of === 0;       // JO / JNO
        case 2: return f.cf === 1;      case 3: return f.cf === 0;       // JB / JAE
        case 4: return f.zf === 1;      case 5: return f.zf === 0;       // JE / JNE
        case 6: return (f.cf | f.zf) === 1; case 7: return (f.cf | f.zf) === 0; // JBE / JA
        case 8: return f.sf === 1;      case 9: return f.sf === 0;       // JS / JNS
        case 10: return f.pf === 1;     case 11: return f.pf === 0;      // JP / JNP
        case 12: return (f.sf ^ f.of) === 1; case 13: return (f.sf ^ f.of) === 0; // JL / JGE
        case 14: return f.zf === 1 || (f.sf ^ f.of) === 1;               // JLE
        case 15: return f.zf === 0 && (f.sf ^ f.of) === 0;               // JG
      }
      return false;
    }

    /* ------------------------------ ALU --------------------------------- */
    /* op: 0 add,1 or,2 adc,3 sbb,4 and,5 sub,6 xor,7 cmp. a,dst; b,src (BigInt). */
    alu(op, a, b, i) {
      const m = MASK[i], sg = SIGN[i], f = this.flags;
      let r, cf = 0n, of = 0n;
      switch (op) {
        case 0: case 2: {                            // ADD / ADC
          const cin = op === 2 ? u(f.cf) : 0n;
          const t = (a & m) + (b & m) + cin;
          r = t & m; cf = t > m ? 1n : 0n;
          of = (((a ^ ~b) & (a ^ r)) & sg);
          f.af = Number(((a ^ b ^ r) >> 4n) & 1n);
          break;
        }
        case 1: r = (a | b) & m; cf = 0n; of = 0n; f.af = 0; break;          // OR
        case 4: r = (a & b) & m; cf = 0n; of = 0n; f.af = 0; break;          // AND
        case 6: r = (a ^ b) & m; cf = 0n; of = 0n; f.af = 0; break;          // XOR
        case 5: case 7: case 3: {                    // SUB / CMP / SBB
          const bin = op === 3 ? u(f.cf) : 0n;
          const t = (a & m) - (b & m) - bin;
          r = t & m; cf = t < 0n ? 1n : 0n;
          of = (((a ^ b) & (a ^ r)) & sg);
          f.af = Number(((a ^ b ^ r) >> 4n) & 1n);
          break;
        }
        default: throw new UnsupportedOpcode('alu op ' + op);
      }
      if (op !== 7) { /* cmp не пишет результат */ }
      f.cf = Number(cf); f.of = Number(of !== 0n);
      this.setZS(r, i); this.setPF(r);
      return r;
    }

    /* INC/DEC: CF сохраняется (для DEC формально заимствуется из займа бита 0). */
    /* OF: инкремент переполняется при переходе +max -> -min (положительное ->
     * отрицательное), декремент — при обратном переходе. */
    inc(a, i) {
      const m = MASK[i], r = (a + 1n) & m, f = this.flags;
      f.of = ((a & SIGN[i]) === 0n && (r & SIGN[i]) !== 0n) ? 1 : 0;
      f.af = Number(((a ^ 1n ^ r) >> 4n) & 1n);
      this.setZS(r, i); this.setPF(r);
      return r;
    }
    dec(a, i) {
      const m = MASK[i], r = (a - 1n) & m, f = this.flags;
      f.of = ((a & SIGN[i]) !== 0n && (r & SIGN[i]) === 0n) ? 1 : 0;
      f.af = Number(((a ^ 1n ^ r) >> 4n) & 1n);
      this.setZS(r, i); this.setPF(r);
      return r;
    }
    neg(a, i) {
      const m = MASK[i], f = this.flags, r = ((~a + 1n)) & m;
      f.cf = r === 0n ? 0 : (a & m) === 0n ? 0 : 1;
      f.of = Number(((a & m) === SIGN[i]) ? 1n : 0n);
      f.af = Number(((a ^ r) >> 4n) & 1n);
      this.setZS(r, i); this.setPF(r);
      return r;
    }
    /* ================= Числовое ALU (горячий путь, без BigInt) ===============
       aluN: операнды i<=2 как Number (маскируются внутри); aluP: пара (lo,hi);
       результат aluP/incP/decP/negP/*P-шифтов — в this._rl/_rh. Флаги (включая
       AF) совпадают с BigInt-версиями. op: 0 add,1 or,2 adc,3 sbb,4 and,5 sub,6 xor,7 cmp. */
    aluN(op, a, b, i) {
      const f = this.flags, m = MASKN[i], sg = SIGNN[i];
      a = a & m; if (a < 0) a += 0x100000000;         // нормализация: &0xffffffff даёт Int32<0
      b = b & m; if (b < 0) b += 0x100000000;
      let r = 0, cf = 0, of = 0;
      switch (op) {
        case 0: case 2: {                            // ADD / ADC
          const t = a + b + (op === 2 ? (f.cf & 1) : 0);
          r = t & m; if (r < 0) r += 0x100000000; cf = t > m ? 1 : 0;
          of = ((a ^ r) & (b ^ r) & sg) ? 1 : 0;
          f.af = ((a ^ b ^ r) >>> 4) & 1;
          break;
        }
        case 1: r = (a | b) >>> 0; f.af = 0; break;  // OR  (>>>0: &/^ дают Int32<0)
        case 4: r = (a & b) >>> 0; f.af = 0; break;  // AND
        case 6: r = (a ^ b) >>> 0; f.af = 0; break;  // XOR
        case 5: case 7: case 3: {                    // SUB / CMP / SBB
          const t = a - b - (op === 3 ? (f.cf & 1) : 0);
          r = t & m; if (r < 0) r += 0x100000000; cf = t < 0 ? 1 : 0;
          of = ((a ^ b) & (a ^ r) & sg) ? 1 : 0;
          f.af = ((a ^ b ^ r) >>> 4) & 1;
          break;
        }
        default: throw new UnsupportedOpcode('alu op ' + op);
      }
      f.cf = cf; f.of = of;
      f.zf = r === 0 ? 1 : 0;
      f.sf = (r & sg) ? 1 : 0;
      f.pf = PF8[r & 255];
      return r;
    }
    aluP(op, alo, ahi, blo, bhi) {
      const f = this.flags;
      let lo = 0, hi = 0, cf = 0, of = 0;
      switch (op) {
        case 0: case 2: {                            // ADD / ADC
          let t = alo + blo + (op === 2 ? (f.cf & 1) : 0);
          let c = 0;
          if (t > 0xffffffff) { t -= TWO32; c = 1; }
          lo = t;
          const s = ahi + bhi + c;
          hi = s >>> 0; cf = s > 0xffffffff ? 1 : 0;
          of = ((ahi ^ hi) & (bhi ^ hi) & 0x80000000) ? 1 : 0;   // OF — по знаку СТАРШЕГО слова
          f.af = ((alo ^ blo ^ lo) >> 4) & 1;
          break;
        }
        // >>>0 обязателен: bitwise-операторы JS дают Int32 (0xffffffff&x -> отрицат.),
        // иначе hi >= 0x80000000 неверно для SF.
        case 1: lo = (alo | blo) >>> 0; hi = (ahi | bhi) >>> 0; f.af = 0; break;
        case 4: lo = (alo & blo) >>> 0; hi = (ahi & bhi) >>> 0; f.af = 0; break;
        case 6: lo = (alo ^ blo) >>> 0; hi = (ahi ^ bhi) >>> 0; f.af = 0; break;
        case 5: case 7: case 3: {                    // SUB / CMP / SBB
          let t = alo - blo - (op === 3 ? (f.cf & 1) : 0);
          let br = 0;
          if (t < 0) { t += TWO32; br = 1; }
          lo = t;
          const s = ahi - bhi - br;
          hi = s >>> 0; cf = s < 0 ? 1 : 0;
          of = ((ahi ^ bhi) & (ahi ^ hi) & 0x80000000) ? 1 : 0;  // OF — по знаку СТАРШЕГО слова
          f.af = ((alo ^ blo ^ lo) >> 4) & 1;
          break;
        }
        default: throw new UnsupportedOpcode('alu op ' + op);
      }
      f.cf = cf; f.of = of;
      f.zf = (lo | hi) === 0 ? 1 : 0;
      f.sf = hi >= 0x80000000 ? 1 : 0;
      f.pf = PF8[lo & 255];
      this._rl = lo; this._rh = hi;
    }
    /* INC/DEC: CF сохраняется; OF — смена знакового бита (+max -> -min). */
    incN(a, i) {
      const f = this.flags, m = MASKN[i], sg = SIGNN[i];
      a = a & m; if (a < 0) a += 0x100000000;
      let r = (a + 1) & m; if (r < 0) r += 0x100000000;
      f.of = ((~a & r) & sg) ? 1 : 0;
      f.af = ((a ^ 1 ^ r) >>> 4) & 1;
      f.zf = r === 0 ? 1 : 0; f.sf = (r & sg) ? 1 : 0; f.pf = PF8[r & 255];
      return r;
    }
    decN(a, i) {
      const f = this.flags, m = MASKN[i], sg = SIGNN[i];
      a = a & m; if (a < 0) a += 0x100000000;
      let r = (a - 1) & m; if (r < 0) r += 0x100000000;
      f.of = ((a & ~r) & sg) ? 1 : 0;
      f.af = ((a ^ 1 ^ r) >>> 4) & 1;
      f.zf = r === 0 ? 1 : 0; f.sf = (r & sg) ? 1 : 0; f.pf = PF8[r & 255];
      return r;
    }
    incP(alo, ahi) {
      const f = this.flags;
      let lo = alo + 1, hi = ahi;
      if (lo > 0xffffffff) { lo -= TWO32; hi = (ahi + 1) >>> 0; }
      f.of = (ahi < 0x80000000 && hi >= 0x80000000) ? 1 : 0;
      f.af = ((alo ^ 1 ^ lo) >> 4) & 1;
      f.zf = (lo | hi) === 0 ? 1 : 0; f.sf = hi >= 0x80000000 ? 1 : 0; f.pf = PF8[lo & 255];
      this._rl = lo; this._rh = hi;
    }
    decP(alo, ahi) {
      const f = this.flags;
      let lo = alo - 1, hi = ahi;
      if (lo < 0) { lo += TWO32; hi = (ahi - 1) >>> 0; }
      f.of = (ahi >= 0x80000000 && hi < 0x80000000) ? 1 : 0;
      f.af = ((alo ^ 1 ^ lo) >> 4) & 1;
      f.zf = (lo | hi) === 0 ? 1 : 0; f.sf = hi >= 0x80000000 ? 1 : 0; f.pf = PF8[lo & 255];
      this._rl = lo; this._rh = hi;
    }
    negP(alo, ahi) {
      const f = this.flags;
      const lo = alo === 0 ? 0 : TWO32 - alo;
      const hi = (~ahi + (alo === 0 ? 0 : 1)) >>> 0;
      f.cf = (alo | ahi) === 0 ? 0 : 1;
      f.of = (ahi === 0x80000000 && alo === 0) ? 1 : 0;
      f.af = ((alo ^ lo) >> 4) & 1;
      f.zf = (lo | hi) === 0 ? 1 : 0; f.sf = hi >= 0x80000000 ? 1 : 0; f.pf = PF8[lo & 255];
      this._rl = lo; this._rh = hi;
    }
    /* Сдвиги без BigInt: shlN/shrN/sarN (i<=2) возвращают результат;
       shlP/shrP/sarP — пара в _rl/_rh. c уже замаскирован (<разрядность). */
    shlN(a, c, i) {
      const f = this.flags, m = MASKN[i], sg = SIGNN[i];
      if (c === 0) { let r = a & m; if (r < 0) r += 0x100000000; return r; }
      let r = (a << c) & m; if (r < 0) r += 0x100000000;   // &0xffffffff -> Int32<0
      f.cf = (a >>> (SZ[i] - c)) & 1;
      if (c === 1) f.of = ((r >>> (SZ[i] - 1)) ^ f.cf) & 1;
      f.zf = r === 0 ? 1 : 0; f.sf = (r & sg) ? 1 : 0; f.pf = PF8[r & 255];
      return r;
    }
    shrN(a, c, i) {
      const f = this.flags, m = MASKN[i], sg = SIGNN[i];
      a = a & m; if (a < 0) a += 0x100000000;
      if (c === 0) return a;
      const r = a >>> c;                                   // >>> уже в пределах m
      f.cf = (a >>> (c - 1)) & 1;
      if (c === 1) f.of = (a & sg) ? 1 : 0;
      f.zf = r === 0 ? 1 : 0; f.sf = (r & sg) ? 1 : 0; f.pf = PF8[r & 255];
      return r;
    }
    sarN(a, c, i) {
      const f = this.flags, m = MASKN[i], sg = SIGNN[i];
      a = a & m; if (a < 0) a += 0x100000000;
      if (c === 0) return a;
      const t = (a | ((a & sg) ? ~m : 0)) | 0;
      let r = (t >> c) & m; if (r < 0) r += 0x100000000;
      f.cf = (a >>> (c - 1)) & 1;
      if (c === 1) f.of = 0;
      f.zf = r === 0 ? 1 : 0; f.sf = (r & sg) ? 1 : 0; f.pf = PF8[r & 255];
      return r;
    }
    shlP(alo, ahi, c) {
      const f = this.flags;
      if (c === 0) { this._rl = alo; this._rh = ahi; return; }
      let lo, hi;
      if (c < 32) { lo = (alo << c) >>> 0; hi = ((ahi << c) | (alo >>> (32 - c))) >>> 0; }
      else if (c === 32) { lo = 0; hi = alo; }
      else { lo = 0; hi = (alo << (c - 32)) >>> 0; }
      f.cf = c <= 32 ? ((ahi >>> (32 - c)) & 1) : ((alo >>> (64 - c)) & 1);
      if (c === 1) f.of = ((hi >>> 31) ^ f.cf) & 1;
      f.zf = (lo | hi) === 0 ? 1 : 0; f.sf = hi >= 0x80000000 ? 1 : 0; f.pf = PF8[lo & 255];
      this._rl = lo; this._rh = hi;
    }
    shrP(alo, ahi, c) {
      const f = this.flags;
      if (c === 0) { this._rl = alo; this._rh = ahi; return; }
      let lo, hi;
      if (c < 32) { hi = ahi >>> c; lo = ((alo >>> c) | (ahi << (32 - c))) >>> 0; }
      else if (c === 32) { hi = 0; lo = ahi; }
      else { hi = 0; lo = ahi >>> (c - 32); }
      f.cf = c <= 32 ? ((alo >>> (c - 1)) & 1) : ((ahi >>> (c - 33)) & 1);
      if (c === 1) f.of = ahi >= 0x80000000 ? 1 : 0;
      f.zf = (lo | hi) === 0 ? 1 : 0; f.sf = hi >= 0x80000000 ? 1 : 0; f.pf = PF8[lo & 255];
      this._rl = lo; this._rh = hi;
    }
    sarP(alo, ahi, c) {
      const f = this.flags;
      if (c === 0) { this._rl = alo; this._rh = ahi; return; }
      let lo, hi;
      const fill = ahi >= 0x80000000 ? 0xffffffff : 0;
      if (c < 32) { hi = ((ahi | 0) >> c) >>> 0; lo = ((alo >>> c) | ((ahi | 0) << (32 - c))) >>> 0; }
      else if (c === 32) { hi = fill; lo = ahi; }
      else { hi = fill; lo = ((ahi | 0) >> (c - 32)) >>> 0; }
      f.cf = c <= 32 ? ((alo >>> (c - 1)) & 1) : ((ahi >>> (c - 33)) & 1);
      if (c === 1) f.of = 0;
      f.zf = (lo | hi) === 0 ? 1 : 0; f.sf = hi >= 0x80000000 ? 1 : 0; f.pf = PF8[lo & 255];
      this._rl = lo; this._rh = hi;
    }
    notOp(a, i) { return (~a) & MASK[i]; }
    /* Сдвиги/повороты: c уже замаскирован вызывающим. */
    shl(a, c, i) {
      const m = MASK[i], sg = SIGN[i], f = this.flags;
      if (c === 0) return a & m;
      const r = (a << BigInt(c)) & m;
      f.cf = Number((a >> BigInt(SZ[i] - c)) & 1n);
      if (c === 1) f.of = (((r & sg) !== 0n) !== (f.cf === 1)) ? 1 : 0;
      this.setZS(r, i); this.setPF(r);
      return r;
    }
    shr(a, c, i) {
      const m = MASK[i], sg = SIGN[i], f = this.flags;
      if (c === 0) return a & m;
      const v = a & m;
      const r = v >> BigInt(c);
      f.cf = Number((v >> BigInt(c - 1)) & 1n);
      if (c === 1) f.of = Number((v & sg) !== 0n ? 1n : 0n);
      this.setZS(r, i); this.setPF(r);
      return r;
    }
    sar(a, c, i) {
      const sg = SIGN[i], f = this.flags, v = a & MASK[i];
      if (c === 0) return v;
      const s = signed(v, i);
      const r = BigInt.asIntN(SZ[i], s) >> BigInt(c);
      f.cf = Number((v >> BigInt(c - 1)) & 1n);
      if (c === 1) f.of = 0;
      const rr = BigInt.asUintN(SZ[i], r);
      this.setZS(rr, i); this.setPF(rr);
      return rr;
    }
    shl1(a, i) { return this.shl(a, 1, i); }
    shr1(a, i) { return this.shr(a, 1, i); }
    sar1(a, i) { return this.sar(a, 1, i); }
    rol(a, c, i) {
      const m = MASK[i], n = BigInt(SZ[i]);
      if (c === 0) return a & m;
      const v = a & m, k = BigInt(c) % n;
      const r = ((v << k) | (v >> (n - k))) & m;
      this.flags.cf = Number(r & 1n);
      if (c === 1) this.flags.of = Number((((r & SIGN[i]) !== 0n) !== (this.flags.cf === 1)) ? 1n : 0n);
      return r;
    }
    ror(a, c, i) {
      const m = MASK[i], n = BigInt(SZ[i]);
      if (c === 0) return a & m;
      const v = a & m, k = BigInt(c) % n;
      const r = ((v >> k) | (v << (n - k))) & m;
      this.flags.cf = Number((r >> (n - 1n)) & 1n);
      if (c === 1) this.flags.of = Number((((r & SIGN[i]) !== 0n) !== (((r >> (n - 2n)) & 1n) !== 0n)) ? 1n : 0n);
      return r;
    }
    /* Шифт-группа по reg-полю: 0 rol,1 ror,2 rcl,3 rcr,4 shl,5 shr,6 sal(=shl),7 sar */
    shiftOp(reg, a, c, i) {
      switch (reg & 7) {
        case 0: return this.rol(a, c, i);
        case 1: return this.ror(a, c, i);
        case 2: return this.rcl(a, c, i);
        case 3: return this.rcr(a, c, i);
        case 4: case 6: return this.shl(a, c, i);
        case 5: return this.shr(a, c, i);
        case 7: return this.sar(a, c, i);
      }
      throw new UnsupportedOpcode('shift reg ' + reg);
    }
    /* RCL/RCR: ротация через CF по (bits+1)-битному кольцу; SF/ZF/PF не меняются. */
    rcl(a, c, i) {
      const bits = BigInt(SZ[i]), m = MASK[i];
      if (c === 0) return a & m;
      let v = a & m, cf = BigInt(this.flags.cf & 1);
      for (let k = 0; k < c; k++) {
        const msb = (v >> (bits - 1n)) & 1n;
        v = ((v << 1n) | cf) & m;
        cf = msb;
      }
      this.flags.cf = Number(cf);
      if (c === 1) this.flags.of = Number((((v >> (bits - 1n)) & 1n) ^ cf) ? 1 : 0);
      return v;
    }
    rcr(a, c, i) {
      const bits = BigInt(SZ[i]), m = MASK[i];
      if (c === 0) return a & m;
      let v = a & m, cf = BigInt(this.flags.cf & 1);
      for (let k = 0; k < c; k++) {
        const lsb = v & 1n;
        v = (cf << (bits - 1n)) | (v >> 1n);
        cf = lsb;
      }
      this.flags.cf = Number(cf);
      if (c === 1) this.flags.of = Number((((v >> (bits - 1n)) & 1n) ^ ((v >> (bits - 2n)) & 1n)) ? 1 : 0);
      return v;
    }
    /* Двойные сдвиги (shld/shrd). */
    shld(a, b, c, i) {
      const m = MASK[i], f = this.flags;
      if (c === 0) return a & m;
      const r = ((a << BigInt(c)) | (b >> BigInt(SZ[i] - c))) & m;
      f.cf = Number((a >> BigInt(SZ[i] - c)) & 1n);
      if (c === 1) f.of = Number((((r & SIGN[i]) !== 0n) !== ((a & SIGN[i]) !== 0n)) ? 1n : 0n);
      this.setZS(r, i); this.setPF(r);
      return r;
    }
    shrd(a, b, c, i) {
      const m = MASK[i], f = this.flags;
      if (c === 0) return a & m;
      const r = ((a >> BigInt(c)) | (b << BigInt(SZ[i] - c))) & m;
      f.cf = Number((a >> BigInt(c - 1)) & 1n);
      if (c === 1) f.of = Number((((r & SIGN[i]) !== 0n) !== ((b & SIGN[i]) !== 0n)) ? 1n : 0n);
      this.setZS(r, i); this.setPF(r);
      return r;
    }

    /* Умножение/деление. */
    mul1(a, b, i, isSigned) {         // {hi, lo}
      const m = MASK[i];
      if (!isSigned) { const p = (a & m) * (b & m); return { lo: p & m, hi: (p >> BigInt(SZ[i])) & m }; }
      const p = signed(a, i) * signed(b, i);
      const pp = BigInt.asUintN(SZ[i] * 2, p);
      return { lo: pp & m, hi: (pp >> BigInt(SZ[i])) & m };
    }
    mulOne(src, i, isSigned) {         // AL/AX/EAX/RAX * src
      const a = this.g(0), { lo, hi } = this.mul1(a, src, i, isSigned);
      if (i === 0) { this.setG8(0, lo); this.setG8(4, hi, true); }   // AH:AL
      else if (i === 1) { this.setG16(0, lo); this.setG16(2, hi); }  // DX:AX
      else if (i === 2) { this.setG32(0, lo); this.setG32(2, hi); }
      else { this.setG(0, lo); this.setG(2, hi); }
      const nz = isSigned ? (signed(hi, i) !== (signed(lo, i) < 0n ? -1n : 0n)) : hi !== 0n;
      this.flags.cf = this.flags.of = nz ? 1 : 0;
      return lo;
    }
    imul2(reg, src, i) {               // 0F 0F AF: reg = reg * rm (знаковое)
      const a = this.g(reg), { lo, hi } = this.mul1(a, src, i, true);
      const want = signed(lo, i) < 0n ? MASK[i] : 0n;   // признак OF/CF: hi != знаковое расш.
      this.flags.cf = this.flags.of = hi === want ? 0 : 1;
      if (i === 2) this.setG32(reg, lo); else if (i === 1) this.setG16(reg, lo);
      else if (i === 0) this.setG8(reg, lo); else this.setG(reg, lo);
      return lo;
    }
    /* ---------- Числовые аналоги умножения (i<=2), без BigInt --------------
       mulNN: 32x32->64 точное (по 16-битным разрядам, всё в пределах Number);
       возвращает младшее i-слово, старшее — в this._mh. Семантика флагов и
       записи совпадает с mul1/mulOne/imul2 (проверка OF/CF: hi != знаковое
       расширение lo). */
    mulNN(a, b, i, isSigned) {
      const m = MASKN[i], sg = SIGNN[i];
      a = (a & m) >>> 0; b = (b & m) >>> 0;
      let lo, hi;
      if (i === 2) {
        const a0 = a & 0xffff, a1 = a >>> 16, b0 = b & 0xffff, b1 = b >>> 16;
        let t = a0 * b0;
        const d0 = t & 0xffff; t = Math.floor(t / 65536);
        t = a1 * b0 + a0 * b1 + t;
        const d1 = t & 0xffff; t = Math.floor(t / 65536);
        t = a1 * b1 + t;
        const d2 = t & 0xffff, d3 = Math.floor(t / 65536);
        lo = ((d1 << 16) | d0) >>> 0;
        hi = ((d3 << 16) | d2) >>> 0;
      } else {                                        // i=0/1: произведение точно
        const p = a * b;
        lo = p & m; hi = Math.floor(p / (m + 1)) & m;
      }
      if (isSigned) {                                 // поправка знака: минус слагаемые старшего разряда
        if (a >= sg) hi = (hi - b) >>> 0;
        if (b >= sg) hi = (hi - a) >>> 0;
        if (i !== 2) hi &= m;
      }
      this._mh = hi >>> 0;
      return lo >>> 0;
    }
    imul2N(reg, src, i) {              // IMUL r, r/m (i<=2) — копия imul2
      const a = this.regN(reg, i);
      const lo = this.mulNN(a, src, i, true);
      const hi = this._mh, m = MASKN[i], sg = SIGNN[i];
      this.flags.cf = this.flags.of = hi === ((lo & sg) ? m : 0) ? 0 : 1;
      this.setRegN(reg, i, lo);
      return lo;
    }
    mulOneN(src, i, isSigned) {        // MUL/IMUL r/m (i<=2) — копия mulOne
      const a = this.regN(0, i);
      const lo = this.mulNN(a, src, i, isSigned);
      const hi = this._mh, sg = SIGNN[i];
      if (i === 0) {                                     // AH:AL (не DL!)
        this.rLo[0] = ((this.rLo[0] & 0xffff0000) | (lo & 0xff) | ((hi & 0xff) << 8)) >>> 0;
      } else { this.setRegN(0, i, lo); this.setRegN(2, i, hi); }
      const nz = isSigned ? hi !== ((lo & sg) ? MASKN[i] : 0) : hi !== 0;
      this.flags.cf = this.flags.of = nz ? 1 : 0;
      return lo;
    }
    divOne(src, i, isSigned) {
      const nbits = SZ[i];
      if ((src & MASK[i]) === 0n) throw new CpuHalt('divide-by-zero');
      let n;                                             // делимое RDX:RAX (8-бит: AX = AH:AL)
      if (i === 0) n = (this.g8(4, true) << 8n) | this.g8(0);
      else if (i === 1) n = (this.g16(2) << 16n) | this.g16(0);
      else if (i === 2) n = (this.g32(2) << 32n) | this.g32(0);
      else n = (this.g(2) << 64n) | this.g(0);
      let q, r;
      if (!isSigned) { const d = src & MASK[i]; q = n / d; r = n % d; }
      else { q = BigInt.asIntN(nbits * 2, n) / signed(src, i); r = BigInt.asIntN(nbits * 2, n) % signed(src, i); }
      const lim = 1n << BigInt(nbits);                   // проверка #DE
      if (!isSigned) { if (q >= lim) throw new CpuHalt('divide overflow'); }
      else { if (q >= (lim >> 1n) || q < -(lim >> 1n)) throw new CpuHalt('divide overflow'); }
      const qu = BigInt.asUintN(nbits, q), ru = BigInt.asUintN(nbits, r);
      if (i === 0) { this.setG8(0, qu); this.setG8(4, ru, true); }   // AL=частное, AH=остаток
      else if (i === 1) { this.setG16(0, qu); this.setG16(2, ru); }
      else if (i === 2) { this.setG32(0, qu); this.setG32(2, ru); }
      else { this.setG(0, qu); this.setG(2, ru); }
      return qu;
    }

    /* BT/BTS/BTR/BTC: бит по индексу (для регистра — по модулю размера). */
    bitOp(regOp, dst, src, i, writeBack) {
      const n = BigInt(SZ[i]);
      let idx = src % n; if (idx < 0n) idx += n;
      const bit = Number((dst >> idx) & 1n);
      this.flags.cf = bit;
      if (!writeBack) return dst;
      switch (regOp) {
        case 4: return dst;                                   // BT
        case 5: return dst | (1n << idx);                     // BTS
        case 6: return dst & ~(1n << idx);                    // BTR
        case 7: return dst ^ (1n << idx);                     // BTC
      }
      return dst;
    }
    /* ------------------------ память и выборка ------------------------ */
    rd(addr, i) {
      const a = typeof addr === 'number' ? addr : Number(BigInt.asUintN(64, addr));
      switch (i) {
        case 0: return u(this.mem.readU8(a));
        case 1: return u(this.mem.readU16(a));
        case 2: return u(this.mem.readU32(a));
        default: return this.mem.readU64(a);
      }
    }
    wr(addr, i, v) {
      const a = typeof addr === 'number' ? addr : Number(BigInt.asUintN(64, addr)); v = BigInt(v);
      switch (i) {
        case 0: this.mem.writeU8(a, Number(v & 0xffn)); break;
        case 1: this.mem.writeU16(a, Number(v & 0xffffn)); break;
        case 2: this.mem.writeU32(a, Number(v & 0xffffffffn)); break;
        default: this.mem.writeU64(a, v & MASK[3]); break;
      }
    }
    /* Выборка из потока инструкции. Байты текущей инструкции всегда лежат в
       icBytes[_fb .. _fb+_fmax) (хит кэша или сплошное заполнение слота в
       _fillSlot до границы страницы). RIP синхронно продвигается (нужен
       rip-относительной адресации). Чтение за _fmax — холодный fallback из
       памяти (инструкция через границу страницы/длиннее 16 Б; не кэшируется). */
    f8() {
      const p = this._fp;
      if (p < this._fmax) { this._fp = p + 1; this.rip += 1; return this.icBytes[this._fb + p]; }
      const v = this.mem.readU8(this.rip);
      this._slot = -1; this._fp = p + 1; this.rip += 1; return v;
    }
    /* f16/f32 возвращают Number (uint16/uint32) — без BigInt в горячем пути;
       64-битные immediates читаются через f64() (BigInt). */
    f16() {
      const p = this._fp;
      if (p + 2 <= this._fmax) {
        const q = this._fb + p; this._fp = p + 2; this.rip += 2;
        return this.icBytes[q] | (this.icBytes[q + 1] << 8);
      }
      const v = this.mem.readU16(this.rip);
      this._slot = -1; this._fp = p + 2; this.rip += 2; return v;
    }
    f32() {
      const p = this._fp;
      if (p + 4 <= this._fmax) {
        const q = this._fb + p; this._fp = p + 4; this.rip += 4;
        return (this.icBytes[q] | (this.icBytes[q + 1] << 8) |
                (this.icBytes[q + 2] << 16) | (this.icBytes[q + 3] << 24)) >>> 0;
      }
      const v = this.mem.readU32(this.rip);
      this._slot = -1; this._fp = p + 4; this.rip += 4; return v;
    }
    f64() {
      const p = this._fp;
      if (p + 8 <= this._fmax) {
        const v = this.icDV.getBigUint64(this._fb + p, true);
        this._fp = p + 8; this.rip += 8; return v;
      }
      const v = this.rd(this.rip, 3);
      this._slot = -1; this._fp = p + 8; this.rip += 8; return v;
    }
    /* Сплошное заполнение слота потоком инструкции из страницы памяти
       (не пересекая её). Возвращает число доступных байтов (<= 16). Слот
       заранее размечается невалидным тегом: если декод сорвётся, старые байты
       слота не будут приняты за чужую кэшированную инструкцию. */
    _fillSlot(rip, slot) {
      const off = rip & 0xfff;
      let n = 4096 - off; if (n > 16) n = 16;
      const dst = slot << 4;
      this.icTag[slot] = -1;
      const mem = this.mem;
      if (mem.hooks.length === 0) {                 // копир без аллокаций (subarray/set грузят GC)
        const pg = mem.page(rip);
        const icb = this.icBytes;
        for (let i = 0; i < n; i++) icb[dst + i] = pg[off + i];
      } else {                                      // MMIO-хуки на коде: побайтно, с onRead
        for (let i = 0; i < n; i++) this.icBytes[dst + i] = mem.readU8(rip + i);
      }
      return n;
    }

    /* Немедленное значение «естественного» размера операнда (16 при 0x66, иначе 32). */
    imm() { return this.opSize === 1 ? this.f16() : this.f32(); }
    /* imm8 со знаковым расширением до размера операнда i. */
    imm8s(i) { return trunc(signed(u(this.f8()), 0), i); }
    /* imm16/imm32 со знаковым расширением до размера операнда i (BigInt). */
    immSign(i) { const v = this.imm(); return trunc(signed(u(v), this.opSize === 1 ? 1 : 2), i); }
    /* Числовые imm (i<=2): знаковое расширение до ширины i как Number (>=0). */
    imm8sN(i) { let v = (this.f8() << 24) >> 24; v &= MASKN[i]; if (v < 0) v += 0x100000000; return v; }
    immSignN(i) {
      let v;
      if (this.opSize === 1) v = (this.f16() << 16) >> 16;
      else v = this.f32() | 0;
      v &= MASKN[i]; if (v < 0) v += 0x100000000; return v;
    }
    /* imm со знаком до 64-бит: пара в _pl/_ph (для grp1/alu k=5 при i=3). */
    immSignP() {
      if (this.opSize === 1) { const v = (this.f16() << 16) >> 16; this._pl = v >>> 0; this._ph = v < 0 ? 0xffffffff : 0; }
      else { const v = this.f32(); this._pl = v; this._ph = (v | 0) < 0 ? 0xffffffff : 0; }
    }

    /* Парная арифметика 64-бит: результат в this._pl/_ph (не вложенные вызовы
       до считывания результата). */
    pa(alo, ahi, blo, bhi) {
      let lo = alo + blo;
      const c = lo > 0xffffffff ? 1 : 0;
      if (c) lo -= TWO32;
      const hi = ahi + bhi + c;
      this._pl = lo; this._ph = hi >>> 0;
    }
    ps(alo, ahi, blo, bhi) {
      let lo = alo - blo;
      const b = lo < 0 ? 1 : 0;
      if (b) lo += TWO32;
      const hi = ahi - bhi - b;
      this._pl = lo; this._ph = hi >>> 0;
    }
    /* Стек: адресная арифметика в Number (RSP гостя < 2^53; уход за 0 —
       всё равно обращение в unmapped-область и ошибка). */
    pushP(lo, hi) {
      this.ps(this.rLo[4], this.rHi[4], 8, 0);
      this.mem.writePair(this._pl + this._ph * TWO32, lo, hi);
      this.rLo[4] = this._pl; this.rHi[4] = this._ph;
    }
    pushNum(v) { this.pushP(v >>> 0, Math.floor(v / TWO32) >>> 0); }   // v >= 0, < 2^53
    pushReg(idx) { idx &= 15; this.pushP(this.rLo[idx], this.rHi[idx]); }
    push(v) { splitInto(v, this._p2); this.pushP(this._p2[0], this._p2[1]); }
    popPair(idx) {
      this.mem.readPair(this.gNum(4), this._p2);
      this.pa(this.rLo[4], this.rHi[4], 8, 0);
      this.rLo[idx & 15] = this._p2[0]; this.rHi[idx & 15] = this._p2[1];
      this.rLo[4] = this._pl; this.rHi[4] = this._ph;
    }
    popN() {
      this.mem.readPair(this.gNum(4), this._p2);
      this.pa(this.rLo[4], this.rHi[4], 8, 0);
      this.rLo[4] = this._pl; this.rHi[4] = this._ph;
      return this._p2[0] + this._p2[1] * TWO32;
    }
    pop() {
      this.mem.readPair(this.gNum(4), this._p2);
      this.pa(this.rLo[4], this.rHi[4], 8, 0);
      this.rLo[4] = this._pl; this.rHi[4] = this._ph;
      return (BigInt(this._p2[1]) << 32n) | BigInt(this._p2[0]);
    }
    call(target) {
      if (typeof target !== 'number' || !Number.isInteger(target)) target = Number(BigInt.asUintN(64, BigInt(target)));
      this.pushNum(this.rip); this.rip = target;
    }

    /* --------------------- ModRM / вычисление адреса ------------------ */
    /* Возвращает { reg, rmIsReg, addr, rm }. i — размер операнда (для доступа к памяти).
       immLen — длина imm, кодированного ПОСЛЕ disp: RIP-относительная база
       обязана быть RIP после всей инструкции (включая imm), а не после disp32.
       addr — Number (плоская identity-модель: адреса гостя заведомо < 2^53;
       rd/wr принимают и BigInt на случай внешних вызовов). */
    addrTerm(r) { r &= 15; const h = this.rHi[r]; return h === 0 ? this.rLo[r] : BigInt(h) * TWO32N + BigInt(this.rLo[r]); }
     modrm(immLen = 0, exact = 0) {
      const b = this.f8();
      const mod = b >> 6, rm3 = b & 7;
      const m = this._mr;
      m.reg = ((b >> 3) & 7) | (this.rex.r << 3);
      m.rm = rm3 | (this.rex.b << 3);
      if (mod === 3) { m.rmIsReg = true; return m; }
      m.rmIsReg = false;
      const a32 = this.adSize === 1;              // 0x67 — 32-битное адресование (редко)
      let addr;
      if (rm3 === 4) {                             /* SIB */
        const sib = this.f8();
        const scale = 1 << (sib >> 6);
        const idx = ((sib >> 3) & 7) | (this.rex.x << 3);
        const baseNo = (sib & 7);
        let a = (baseNo === 5 && mod === 0) ? (this.f32() | 0)
                                            : this.addrTerm(baseNo | (this.rex.b << 3));
        if (!(idx === 4 && this.rex.x === 0)) {
          const t = this.addrTerm(idx);
          a = (typeof a === 'bigint' || typeof t === 'bigint') ? BigInt(a) + BigInt(t) * BigInt(scale) : a + t * scale;
        }
        addr = a;
      } else if (mod === 0 && rm3 === 5) {         /* RIP-relative: база = RIP после всей инструкции */
        const d = this.f32() | 0;                  // ВАЖНО: прочитать до this.rip (f32 двигает rip)
        addr = this.rip + d + immLen;
      } else {
        addr = this.addrTerm(m.rm);
      }
      if (mod === 1 || mod === 2) {
        const d = mod === 1 ? ((this.f8() << 24) >> 24) : (this.f32() | 0);
        addr = typeof addr === 'bigint' ? addr + BigInt(d) : addr + d;
      }
      if (this.seg === 0x64 || this.seg === 0x65) {
        const sb = Number(this.seg === 0x64 ? this.fsBase : this.gsBase);
        addr = typeof addr === 'bigint' ? addr + BigInt(sb) : addr + sb;
      }
      /* exact=1: точное (mod 2^64) BigInt-значение EA. Нужно для LEA, где EA —
         данные, а не адрес памяти: уходящий в отрицательную зону результат
         (lea -0xe(%rcx),%eax при rcx=4 -> 0xFFFFFFF6) в Number-представлении
         терял бы точность и округлялся до 2^64, т.е. 0. */
      if (exact) m.addrBig = typeof addr === 'bigint' ? BigInt.asUintN(64, addr)
                       : BigInt.asUintN(64, BigInt(Number.isInteger(addr) ? addr : Math.round(addr)));
      if (typeof addr === 'bigint') addr = Number(BigInt.asUintN(64, addr));
      else if (!Number.isSafeInteger(addr) || addr < 0) addr = Number(BigInt.asUintN(64, BigInt(addr)));
      m.addr = a32 ? (addr >>> 0) : addr;
      return m;
    }

    /* Чтение/запись операнда заданного размера (регистр или память). */
    /* Числовые аналоги getOp/setOp для i<=2 и пары для i=3 (результат _ml/_mh). */
    opN(m, i) {
      if (m.rmIsReg) return this.regN(m.rm, i);
      switch (i) {
        case 0: return this.mem.readU8(m.addr);
        case 1: return this.mem.readU16(m.addr);
        default: return this.mem.readU32(m.addr) >>> 0;
      }
    }
    setOpN(m, i, v) {
      if (m.rmIsReg) { this.setRegN(m.rm, i, v); return; }
      switch (i) {
        case 0: this.mem.writeU8(m.addr, v); break;
        case 1: this.mem.writeU16(m.addr, v); break;
        default: this.mem.writeU32(m.addr, v); break;
      }
    }
    loadP(m) {
      if (m.rmIsReg) { this._ml = this.rLo[m.rm]; this._mh = this.rHi[m.rm]; }
      else { this.mem.readPair(m.addr, this._p2); this._ml = this._p2[0]; this._mh = this._p2[1]; }
    }
    storeP(m) {
      if (m.rmIsReg) { this.rLo[m.rm] = this._rl; this.rHi[m.rm] = this._rh; }
      else this.mem.writePair(m.addr, this._rl, this._rh);
    }
    getOp(m, i) {
      if (m.rmIsReg) return this.getRegIdx(m.rm, i);
      return this.rd(m.addr, i);
    }
    setOp(m, i, v) {
      if (m.rmIsReg) this.setRegIdx(m.rm, i, v); else this.wr(m.addr, i, v);
    }
    getRegIdx(idx, i) {
      switch (i) {
        case 0: return this.g8(idx, idx >= 4 && !this.hasRex);
        case 1: return this.g16(idx);
        case 2: return this.g32(idx);
        default: return this.g(idx);
      }
    }
    setRegIdx(idx, i, v) {
      v = BigInt(v);
      switch (i) {
        case 0: this.setG8(idx, v, idx >= 4 && !this.hasRex); break;
        case 1: this.setG16(idx, v); break;
        case 2: this.setG32(idx, v); break;
        default: this.setG(idx, v); break;
      }
    }
    /* ------------------------------ Исполнение --------------------------- */
    setRip(a) { this.rip = Number(BigInt.asUintN(64, BigInt(a))); }
    getReg(n) { return this.g(n); }
    setReg(n, v) { this.setG(n, BigInt(v) & MASK[3]); }

    /* Размер операнда по умолчанию: 8/16/32/64 -> код 0/1/2/3. */
    opI() { return this.rex.w ? 3 : (this.opSize ? 1 : 2); }

    flagsValue() {
      const f = this.flags;
      let v = 0x2;                                  // bit1 всегда 1
      if (f.cf) v |= 0x001; if (f.pf) v |= 0x004; if (f.af) v |= 0x010;
      if (f.zf) v |= 0x040; if (f.sf) v |= 0x080; if (f.if) v |= 0x200;
      if (f.df) v |= 0x400;
      if (f.of) v |= 0x800; if (f.rf) v |= 0x10000;
      return v;
    }
    setFlagsValue(v) {
      const f = this.flags;
      v |= 0;
      f.cf = v & 1; f.pf = (v >> 2) & 1; f.af = (v >> 4) & 1;
      f.zf = (v >> 6) & 1; f.sf = (v >> 7) & 1; f.if = (v >> 9) & 1; f.df = (v >> 10) & 1;
      f.of = (v >> 11) & 1;
    }

    /* Общий шаблон опкодов 0x00..0x3F: 6 форм одной ALU-операции. */
    aluGroup(op, b) {
      const i = this.opI(), k = b & 7;
      if (k >= 6) { this.unsup('bad ALU form 0x' + b.toString(16)); return; }
      if (k === 0 || k === 1) {
        const si = k === 0 ? 0 : i, m = this.modrm();
        if (si === 3) {
          this.loadP(m);
          this.aluP(op, this._ml, this._mh, this.rLo[m.reg], this.rHi[m.reg]);
          if (op !== 7) this.storeP(m);
        } else {
          const r = this.aluN(op, this.opN(m, si), this.regN(m.reg, si), si);
          if (op !== 7) this.setOpN(m, si, r);
        }
      } else if (k === 2 || k === 3) {
        const si = k === 2 ? 0 : i, m = this.modrm();
        if (si === 3) {
          this.loadP(m);
          this.aluP(op, this.rLo[m.reg], this.rHi[m.reg], this._ml, this._mh);
          if (op !== 7) { this.rLo[m.reg] = this._rl; this.rHi[m.reg] = this._rh; }
        } else {
          const r = this.aluN(op, this.regN(m.reg, si), this.opN(m, si), si);
          if (op !== 7) this.setRegN(m.reg, si, r);
        }
      } else if (k === 4) {
        const r = this.aluN(op, this.rLo[0] & 0xff, this.f8(), 0);
        if (op !== 7) this.rLo[0] = (this.rLo[0] & 0xffffff00) | r;
      } else {
        if (i === 3) {
          this.immSignP();
          this.aluP(op, this.rLo[0], this.rHi[0], this._pl, this._ph);
          if (op !== 7) { this.rLo[0] = this._rl; this.rHi[0] = this._rh; }
        } else {
          const r = this.aluN(op, this.regN(0, i), this.immSignN(i), i);
          if (op !== 7) this.setRegN(0, i, r);
        }
      }
    }

    /* Группа 1 (0x80/0x81/0x83): alu r/m, imm. */
    grp1(b) {
      const i = b === 0x80 ? 0 : this.opI();
      const m = this.modrm(b === 0x81 ? (this.opSize === 1 ? 2 : 4) : 1);
      const op = m.reg & 7;
      if (i === 3) {
        this.loadP(m);
        const alo = this._ml, ahi = this._mh;
        if (b === 0x83) { const v = (this.f8() << 24) >> 24; this._pl = v >>> 0; this._ph = v < 0 ? 0xffffffff : 0; }
        else if (this.opSize === 1) { const v = (this.f16() << 16) >> 16; this._pl = v >>> 0; this._ph = v < 0 ? 0xffffffff : 0; }
        else { const v = this.f32(); this._pl = v; this._ph = (v | 0) < 0 ? 0xffffffff : 0; }
        this.aluP(op, alo, ahi, this._pl, this._ph);
        if (op !== 7) this.storeP(m);
        return;
      }
      const dst = this.opN(m, i);
      let src;
      if (b === 0x81) src = this.immSignN(i);
      else if (b === 0x80) src = this.f8();
      else src = this.imm8sN(i);
      const r = this.aluN(op, dst, src, i);
      if (op !== 7) this.setOpN(m, i, r);
    }

    /* Группа 3 (0xF6/0xF7): test imm, not, neg, mul, imul, div, idiv. */
    grp3(b) {
      const i = b === 0xF6 ? 0 : this.opI();
      /* TEST /0,/1 читает imm ПОСЛЕ disp -> RIP-база должна его учитывать */
      const pk = this.mem.readU8(this.rip) >> 3 & 7;  // peek modrm без продвижения
      const immLen = pk < 2 ? (b === 0xF6 ? 1 : (this.opSize === 1 ? 2 : 4)) : 0;
      const m = this.modrm(immLen), op = m.reg & 7;
      if (i <= 2) {                                   // числовой путь (без BigInt)
        switch (op) {
          case 0: case 1:                             // TEST r/m, imm
            this.aluN(4, this.opN(m, i), i === 0 ? this.f8() : this.immSignN(i), i); break;
          case 2: this.setOpN(m, i, (~this.opN(m, i) & MASKN[i]) >>> 0); break;   // NOT
          case 3: this.setOpN(m, i, this.aluN(5, 0, this.opN(m, i), i)); break;   // NEG = 0 - x
          case 4: case 5: this.mulOneN(this.opN(m, i), i, op === 5); break;       // MUL / IMUL
          default: this.divOne(this.getOp(m, i), i, op === 7); break;             // DIV / IDIV
        }
        return;
      }
      const src = this.getOp(m, i);
      switch (op) {
        case 0: case 1: {                                     // TEST
          const imm = i === 0 ? u(this.f8()) : this.immSign(i);
          this.alu(4, src, imm, i); break;                    // AND без записи
        }
        case 2: this.setOp(m, i, this.notOp(src, i)); break;
        case 3: this.setOp(m, i, this.neg(src, i)); break;
        case 4: this.mulOne(src, i, false); break;
        case 5: this.mulOne(src, i, true); break;
        case 6: this.divOne(src, i, false); break;
        default: this.divOne(src, i, true); break;
      }
    }

    /* Группа сдвигов: b=0xD0/0xD1 (1), 0xD2/0xD3 (CL), 0xC0/0xC1 (imm8). */
    grpShift(mode, b) {
      const i = (b === 0xD0 || b === 0xC0) ? 0 : this.opI();
      const m = this.modrm(mode === 2 ? 1 : 0), op = m.reg & 7;
      const cmask = SZ[i] === 64 ? 63 : 31;
      if (op >= 4) {                                  // shl/shr/sal/sar — числовой путь
        let c;
        if (mode === 0) c = 1;
        else if (mode === 1) c = this.rLo[1] & cmask;
        else c = this.f8() & cmask;
        if (i === 3) {
          this.loadP(m);
          if (op === 5) this.shrP(this._ml, this._mh, c);
          else if (op === 7) this.sarP(this._ml, this._mh, c);
          else this.shlP(this._ml, this._mh, c);
          this.storeP(m);
        } else {
          const a = this.opN(m, i);
          const r = op === 5 ? this.shrN(a, c, i) : op === 7 ? this.sarN(a, c, i) : this.shlN(a, c, i);
          this.setOpN(m, i, r);
        }
        return;
      }
      const dst = this.getOp(m, i);
      let c;
      if (mode === 0) c = 1;
      else if (mode === 1) c = Number(this.g8(1, false)) & cmask;
      else c = this.f8() & cmask;
      this.setOp(m, i, this.shiftOp(op, dst, c, i));
    }

    /* Строковые операции: kind 0 movs, 1 cmps, 2 stos, 3 lods, 4 scas.
       Счётчик и указатели — Number, обратная запись регистров один раз.
       Быстрые пути: rep movs (без перекрытия) и rep stosb — блоками через
       mem.copyMem/fillMem; rep(e/ne) cmpsb/scasb — сканом буферами по 64К,
       флаги от последнего CMP. */
    stringOp(kind, i) {
      const dir = this.flags.df ? -1 : 1;
      const w = [1, 2, 4, 8][i];
      const useRep = this.rep !== 0;
      let cnt = useRep ? Number(this.g(1)) : 1;
      if (useRep && cnt === 0) return;
      if (cnt > MAX_REP) throw new CpuHalt('rep: limit exceeded ' + MAX_REP);
      let si = Number(this.g(6)), di = Number(this.g(7));

      if (useRep && this.rep === 1 && dir > 0 && kind === 2 && i === 0) {   // rep stosb
        this.mem.fillMem(di, this.rLo[0] & 0xff, cnt);
        this.setG(7, di + cnt); this.setG(1, 0n); return;
      }
      if (useRep && this.rep === 1 && dir > 0 && kind === 0 &&
          (di + cnt * w <= si || si + cnt * w <= di)) {      // rep movs без перекрытия
        let left = cnt * w, s = si, d = di;
        while (left > 0) {
          const n = Math.min(left, 1 << 22);
          this.mem.copyMem(d, s, n);
          s += n; d += n; left -= n;
        }
        this.setG(6, si + cnt * w); this.setG(7, di + cnt * w); this.setG(1, 0n); return;
      }
      /* rep(e/ne) scasb: скан на совпадение (repne) / несовпадение (repe) с AL. */
      if (useRep && (this.rep === 1 || this.rep === 2) && kind === 4 && i === 0 &&
          dir > 0 && cnt >= 8) {
        const al = this.rLo[0] & 0xff;
        const stopEq = this.rep === 2;                   // repne: останавливаемся на равенстве
        let k = 0, hit = -1;
        while (k < cnt) {
          const n = Math.min(cnt - k, 65536);
          const buf = this.mem.readBytes(di + k, n);
          for (let j = 0; j < n; j++) {
            if ((buf[j] === al) === stopEq) { hit = k + j; break; }
          }
          if (hit >= 0) break;
          k += n;
        }
        const proc = hit >= 0 ? hit + 1 : cnt;
        this.alu(5, u(al), u(this.mem.readU8(di + proc - 1)), 0);
        this.setG(7, di + proc); this.setG(1, BigInt(cnt - proc)); return;
      }
      /* rep(e/ne) cmpsb: попарный скан двух буферов. */
      if (useRep && (this.rep === 1 || this.rep === 2) && kind === 1 && i === 0 &&
          dir > 0 && cnt >= 8) {
        const stopEq = this.rep === 2;
        let k = 0, hit = -1;
        while (k < cnt) {
          const n = Math.min(cnt - k, 65536);
          const a = this.mem.readBytes(si + k, n), b = this.mem.readBytes(di + k, n);
          for (let j = 0; j < n; j++) {
            if ((a[j] === b[j]) === stopEq) { hit = k + j; break; }
          }
          if (hit >= 0) break;
          k += n;
        }
        const proc = hit >= 0 ? hit + 1 : cnt;
        this.alu(5, u(this.mem.readU8(si + proc - 1)), u(this.mem.readU8(di + proc - 1)), 0);
        this.setG(6, si + proc); this.setG(7, di + proc);
        this.setG(1, BigInt(cnt - proc)); return;
      }

      const acc0 = kind === 4 ? this.getRegIdx(0, i) : 0n;   // scas: AL/EAX/RAX — константа цикла
      for (;;) {
        switch (kind) {
          case 0: this.wr(di, i, this.rd(si, i)); break;
          case 1: this.alu(5, this.rd(si, i), this.rd(di, i), i); break;
          case 2: this.wr(di, i, this.getRegIdx(0, i)); break;
          case 3: this.setRegIdx(0, i, this.rd(si, i)); break;
          case 5: this.wr(di, i, this.inPort(this.g(2) & 0xffffn, w)); break;   // INS: [RDI] <- [DX]
          case 6: this.outPort(this.g(2) & 0xffffn, w, this.rd(si, i)); break;  // OUTS: [DX] <- [RSI]
          default: this.alu(5, acc0, this.rd(di, i), i); break;
        }
        if (kind !== 2 && kind !== 5) si += dir * w;   // movs/cmps/lods/scas/outs двигают RSI
        if (kind !== 3 && kind !== 6) di += dir * w;   // movs/cmps/stos/scas/ins двигают RDI
        if (!useRep) break;
        cnt--;
        if (cnt === 0) break;
        if (kind === 1 || kind === 4) {                // cmps/scas: repe/repne по ZF
          if (this.rep === 1 && this.flags.zf === 0) break;   // REPE
          if (this.rep === 2 && this.flags.zf === 1) break;   // REPNE
        }
      }
      if (kind !== 2 && kind !== 5) this.setG(6, si);
      if (kind !== 3 && kind !== 6) this.setG(7, di);
      if (useRep) this.setG(1, BigInt(cnt));
    }

    /* Прыжок по условию (rel — знаковое число). */
    jcc(cond, rel) { if (this.cond(cond)) this.rip += rel; }

    /* Один шаг. null — продолжаем; строка — причина остановки. */
    step() {
      if (typeof this.rip !== 'number') this.rip = Number(BigInt.asUintN(64, this.rip));
      const startRip = this.rip;
      this.instrStart = startRip;
      this.rex = this._noRex; this.hasRex = false; this.opSize = 0; this.adSize = 0;
      this.rep = 0; this.lock = 0; this.seg = 0;

      /* Хуки: _hookMode === 0 — нет вовсе (нулевая стоимость). Иначе:
         бит 1 — адресные хуки линейным scan (<=8), бит 2 — Map.get (>8),
         бит 4 — глобальный exec-хук (вызывается на каждой инструкции).
         Совпадение адресного хука важнее глобального (глобальный — fallback). */
      const m = this._hookMode;
      if (m !== 0) {
        let h;
        if (m & 1) {
          const a = this._addrFast;
          for (let i = 0; i < a.length; i++)
            if (a[i] === startRip) { h = this._addrHooks.get(startRip); break; }
        } else if (m & 2) h = this._addrHooks.get(startRip);
        if (h === undefined && (m & 4)) h = this._execHook;
        if (h !== undefined) {
          const hr = h(startRip, this);
          if (typeof hr === 'string') return hr;
          if (hr) return null;                                // хук полностью обработал «вызов»
        }
      }

      /* Поток инструкции всегда в слоте icBytes[_fb .. _fb+_fmax): хит кэша —
         байты уже там; промах — сплошное заполнение слота из страницы. Хук мог
         увести RIP — декодируем с нового адреса, не кэшируя (startRip ему уже
         «показан»). */
      this._fp = 0;
      if (this.rip !== startRip) {
        const s = icHash(this.rip);
        this._slot = -1; this._fb = s << 4; this._fmax = this._fillSlot(this.rip, s);
      } else {
        const slot = icHash(startRip);
        this._fb = slot << 4; this._slot = -1;
        if (this.icTag[slot] === startRip) this._fmax = 16;   // хит: все байты инструкции в слоте
        else { this._slot = slot; this._fmax = this._fillSlot(startRip, slot); }
      }

      let b;
      for (;;) {
        b = this.f8();
        const t = PFX[b];
        if (t === 0) break;
        switch (t) {
          case 1: {                                           // REX
            const rx = this._rex;
            rx.w = (b >> 3) & 1; rx.r = (b >> 2) & 1; rx.x = (b >> 1) & 1; rx.b = b & 1;
            this.rex = rx; this.hasRex = true; break;
          }
          case 2: this.opSize = 1; break;
          case 3: this.adSize = 1; break;
          case 4: this.rep = 2; break;                        // REPNE / REPE / SSE non-F3
          case 5: this.rep = 1; break;                        // REP / REPE / SSE F3
          case 6: this.lock = 1; break;
          default: this.seg = b; break;                       // 7 — сегментный
        }
      }
      this.opByte = b;
      if (this.trace) this.trace(this, startRip, b);

      const r = this.execOp(b);
      if (r === null && this._slot >= 0 && this._fp >= 1 && this._fp <= 15) this._icPut(startRip, this._fp);
      return r;
    }

    /* Тело диспетчера: исполнение по уже выбранному первому байту опкода. */
    execOp(b) {
      switch (b) {
        case 0x00: case 0x01: case 0x02: case 0x03: case 0x04: case 0x05: this.aluGroup(0, b); break; // ADD
        case 0x08: case 0x09: case 0x0a: case 0x0b: case 0x0c: case 0x0d: this.aluGroup(1, b); break; // OR
        case 0x0f: return this.map0f();
        case 0x10: case 0x11: case 0x12: case 0x13: case 0x14: case 0x15: this.aluGroup(2, b); break; // ADC
        case 0x18: case 0x19: case 0x1a: case 0x1b: case 0x1c: case 0x1d: this.aluGroup(3, b); break; // SBB
        case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: this.aluGroup(4, b); break; // AND
        case 0x28: case 0x29: case 0x2a: case 0x2b: case 0x2c: case 0x2d: this.aluGroup(5, b); break; // SUB
        case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: this.aluGroup(6, b); break; // XOR
        case 0x38: case 0x39: case 0x3a: case 0x3b: case 0x3c: case 0x3d: this.aluGroup(7, b); break; // CMP
        case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
          this.pushReg((b - 0x50) | (this.rex.b << 3)); break;
        case 0x58: case 0x59: case 0x5a: case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f:
          this.popPair((b - 0x58) | (this.rex.b << 3)); break;
        case 0x63: {                                           // MOVSXD r64, r/m32
          const m = this.modrm();
          const v = this.opN(m, 2);
          this.rLo[m.reg] = v; this.rHi[m.reg] = v >= 0x80000000 ? 0xffffffff : 0; break;
        }
        case 0x68: { const v = this.f32(); this.pushP(v, (v | 0) < 0 ? 0xffffffff : 0); break; }
        case 0x69: {                                           // IMUL r, r/m, imm32
          const i = this.opI(), m = this.modrm(this.opSize === 1 ? 2 : 4);
          const { lo, hi } = this.mul1(this.getOp(m, i), this.immSign(i), i, true);
          this.setRegIdx(m.reg, i, lo);
          this.flags.cf = this.flags.of = hi === (signed(lo, i) < 0n ? MASK[i] : 0n) ? 0 : 1;
          break;
        }
        case 0x6a: { const v = (this.f8() << 24) >> 24; this.pushP(v >>> 0, v < 0 ? 0xffffffff : 0); break; }
        case 0x6b: {                                           // IMUL r, r/m, imm8
          const i = this.opI(), m = this.modrm(1);
          const { lo, hi } = this.mul1(this.getOp(m, i), this.imm8s(i), i, true);
          this.setRegIdx(m.reg, i, lo);
          this.flags.cf = this.flags.of = hi === (signed(lo, i) < 0n ? MASK[i] : 0n) ? 0 : 1;
          break;
        }
        case 0x6c: this.stringOp(5, 0); break;                    // INSB
        case 0x6d: this.stringOp(5, this.opI()); break;           // INSW/INSD
        case 0x6e: this.stringOp(6, 0); break;                    // OUTSB
        case 0x6f: this.stringOp(6, this.opI()); break;           // OUTSW/OUTSD
        case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75: case 0x76: case 0x77:
        case 0x78: case 0x79: case 0x7a: case 0x7b: case 0x7c: case 0x7d: case 0x7e: case 0x7f:
          this.jcc(b & 15, (this.f8() << 24) >> 24); break;
        case 0x80: case 0x81: case 0x83: this.grp1(b); break;
        case 0x84: case 0x85: {                                // TEST
          const i = b === 0x84 ? 0 : this.opI(), m = this.modrm();
          if (i === 3) {
            this.loadP(m);
            this.aluP(4, this._ml, this._mh, this.rLo[m.reg], this.rHi[m.reg]);
          } else this.aluN(4, this.opN(m, i), this.regN(m.reg, i), i);
          break;
        }
        case 0x86: case 0x87: {                                // XCHG r/m, r
          const i = b === 0x86 ? 0 : this.opI(), m = this.modrm();
          if (i === 3) {
            if (m.rmIsReg) {
              let t = this.rLo[m.rm]; this.rLo[m.rm] = this.rLo[m.reg]; this.rLo[m.reg] = t;
              t = this.rHi[m.rm]; this.rHi[m.rm] = this.rHi[m.reg]; this.rHi[m.reg] = t;
            } else {
              this.mem.readPair(m.addr, this._p2);
              this.mem.writePair(m.addr, this.rLo[m.reg], this.rHi[m.reg]);
              this.rLo[m.reg] = this._p2[0]; this.rHi[m.reg] = this._p2[1];
            }
          } else {
            const t = this.opN(m, i);
            this.setOpN(m, i, this.regN(m.reg, i));
            this.setRegN(m.reg, i, t);
          }
          break;
        }
        case 0x88: case 0x89: case 0x8a: case 0x8b: {           // MOV
          const i = (b & 1) ? this.opI() : 0;
          const m = this.modrm();
          if ((b & 2) === 0) {                                  // MOV r/m, r
            if (i === 3) {
              if (m.rmIsReg) {
                this.rLo[m.rm] = this.rLo[m.reg]; this.rHi[m.rm] = this.rHi[m.reg];  // КОПИЯ (не swap!)
              } else this.mem.writePair(m.addr, this.rLo[m.reg], this.rHi[m.reg]);
            } else this.setOpN(m, i, this.regN(m.reg, i));
          } else {                                              // MOV r, r/m
            if (i === 3) {
              if (m.rmIsReg) { this.rLo[m.reg] = this.rLo[m.rm]; this.rHi[m.reg] = this.rHi[m.rm]; }
              else {
                this.mem.readPair(m.addr, this._p2);
                this.rLo[m.reg] = this._p2[0]; this.rHi[m.reg] = this._p2[1];
              }
            } else this.setRegN(m.reg, i, this.opN(m, i));
          }
          break;
        }
        case 0x8c: {                                           // MOV r/m16, Sreg (сегменты не моделируются: константы GDT OVMF)
          const m = this.modrm();
          this.setOpN(m, 1, (m.reg & 7) === 1 ? 0x38 : 0x18);  // CS=LINEAR_CODE64_SEL, остальные=LINEAR_SEL
          break;
        }
        case 0x8d: {                                           // LEA
          const m = this.modrm(0, 1);
          if (m.rmIsReg) throw new UnsupportedOpcode('LEA reg,reg');
          const w = this.rex.w ? 3 : this.opSize ? 1 : 2;
          /* EA — это данные, а не адрес: нужно точное значение mod 2^64
             (см. modrm(immLen, exact)); 0x67 -> 32-битный EA с расширением 0. */
          let v = this.adSize === 1 ? BigInt.asUintN(32, m.addrBig) : m.addrBig;
          this.setRegN(m.reg, w, w === 3 ? v : Number(BigInt.asUintN(w === 1 ? 16 : 32, v)));
          break;
        }
        case 0x8e: {                                           // MOV Sreg, r/m16 — сегменты не моделируются (чтение ради faults)
          const m = this.modrm();
          if (!m.rmIsReg) this.opN(m, 1);
          break;
        }
        case 0x8f: {                                           // POP r/m
          const m = this.modrm();
          this.setOp(m, 3, this.pop()); break;
        }
        case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97: {
          // XCHG rAX, r(REX.B<<3 | i); 0x90 без REX.B = NOP (самообмен)
          const w = this.rex.w ? 3 : 2;
          const idx = ((this.rex.b ? 1 : 0) << 3) | (b - 0x90);
          const t = this.regN(0, w);
          const v = this.regN(idx, w);
          this.setRegN(0, w, v); this.setRegN(idx, w, t);
          break;
        }
        case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97: {
          const r = (b - 0x90) | (this.rex.b << 3);
          let t = this.rLo[0]; this.rLo[0] = this.rLo[r]; this.rLo[r] = t;
          t = this.rHi[0]; this.rHi[0] = this.rHi[r]; this.rHi[r] = t; break;
        }
        case 0x98: {                                           // CBW/CWDE/CDQE — источник AL/AX/EAX, приёмник RAX
          const i = this.opI();
          if (i === 1) this.setG16(0, BigInt.asUintN(16, signed(this.g8(0, false), 0)));      // CBW: AX := sext(AL)
          else if (i === 2) this.setG32(0, BigInt.asUintN(32, signed(this.g16(0), 1)));       // CWDE: EAX := sext(AX), старшие 32 обнуляются
          else this.setG(0, BigInt.asUintN(64, signed(this.g(0), 2)));                        // CDQE: RAX := sext(EAX)
          break;
        }
        case 0x99: {                                           // CWD/CDQ/CQO
          const i = this.opI(), fill = (this.rLo[0] & SIGNN[i]) !== 0 ? MASKN[i] : 0;
          if (i === 3) { this.rLo[2] = fill; this.rHi[2] = fill; }
          else this.setRegN(2, i, fill);
          break;
        }
        case 0x9b: break;                                      // FWAIT — nop
        case 0x9c: this.push(u(this.flagsValue())); break;
        case 0x9d: this.setFlagsValue(Number(this.pop() & 0xffffffffn)); break;
        case 0x9e: {                                           // SAHF
          const v = Number(this.g8(4, !this.hasRex));
          this.flags.cf = v & 1; this.flags.pf = (v >> 2) & 1; this.flags.af = (v >> 4) & 1;
          this.flags.zf = (v >> 6) & 1; this.flags.sf = (v >> 7) & 1; break;
        }
        case 0x9f: this.setG8(4, u(this.flagsValue() & 0xff), !this.hasRex); break;
        case 0xa0: case 0xa1: case 0xa2: case 0xa3: {            // MOV moffs
          const i = b === 0xa0 ? 0 : this.opI();
          const off = this.adSize === 1 ? u(this.f32()) : this.f64();
          const a = ((this.seg === 0x64 ? this.fsBase : this.seg === 0x65 ? this.gsBase : 0n) + off) & MASK[3];
          if (b < 0xa2) this.wr(a, i, this.getRegIdx(0, i)); else this.setRegIdx(0, i, this.rd(a, i));
          break;
        }
        case 0xa4: this.stringOp(0, 0); break;
        case 0xa5: this.stringOp(0, this.opI()); break;
        case 0xa6: this.stringOp(1, 0); break;
        case 0xa7: this.stringOp(1, this.opI()); break;
        case 0xa8: this.aluN(4, this.rLo[0] & 0xff, this.f8(), 0); break;
        case 0xa9: {
          const i = this.opI();
          if (i === 3) { this.immSignP(); this.aluP(4, this.rLo[0], this.rHi[0], this._pl, this._ph); }
          else this.aluN(4, this.regN(0, i), this.immSignN(i), i);
          break;
        }
        case 0xaa: this.stringOp(2, 0); break;
        case 0xab: this.stringOp(2, this.opI()); break;
        case 0xac: this.stringOp(3, 0); break;
        case 0xad: this.stringOp(3, this.opI()); break;
        case 0xae: this.stringOp(4, 0); break;
        case 0xaf: this.stringOp(4, this.opI()); break;
        case 0xb0: case 0xb1: case 0xb2: case 0xb3: case 0xb4: case 0xb5: case 0xb6: case 0xb7:
          this.setRegN((b - 0xb0) | (this.rex.b << 3), 0, this.f8()); break;
        case 0xb8: case 0xb9: case 0xba: case 0xbb: case 0xbc: case 0xbd: case 0xbe: case 0xbf: {
          const r = (b - 0xb8) | (this.rex.b << 3);
          if (this.rex.w) {
            if (this._fp + 8 <= this._fmax) {                 // из буфера слота — без BigInt
              const q = this._fb + this._fp; this.rip += 8; this._fp += 8;
              this.rLo[r] = this.icDV.getUint32(q, true); this.rHi[r] = this.icDV.getUint32(q + 4, true);
            } else {
              const v = this.f64();
              this.rLo[r] = Number(v & 0xffffffffn); this.rHi[r] = Number(v >> 32n);
            }
          } else if (this.opSize === 1) this.rLo[r] = (this.rLo[r] & 0xffff0000) | this.f16();
          else { this.rLo[r] = this.f32(); this.rHi[r] = 0; }
          break;
        }
        case 0xc0: this.grpShift(2, b); break;
        case 0xc1: this.grpShift(2, b); break;
        case 0xc2: {
          const n = this.f16(); const v = this.popN();
          this.pa(this.rLo[4], this.rHi[4], n, 0);
          this.rLo[4] = this._pl; this.rHi[4] = this._ph;
          this.rip = v; break;
        }
        case 0xc3: this.rip = this.popN(); break;
        case 0xc4: case 0xc5: this.unsup('VEX/LES (0x' + b.toString(16) + ') — AVX not supported'); break;
        case 0xc6: { const m = this.modrm(1); this.setOpN(m, 0, this.f8()); break; }
        case 0xc7: {
          const i = this.opI(), m = this.modrm(this.opSize === 1 ? 2 : 4);
          if (i === 3) {
            const v = this.f32(); this._rl = v; this._rh = (v | 0) < 0 ? 0xffffffff : 0;
            this.storeP(m);
          } else this.setOpN(m, i, this.immSignN(i));
          break;
        }
        case 0xc8: {                                        // ENTER imm16, imm8 (Intel: TFrame = SP-8-alloc)
          const alloc = u(this.f16()), nesting = this.f8() & 31;
          const tframe = trunc(this.g(4) - 8n - alloc, 3);
          this.push(this.g(5));
          if (nesting > 0) {
            for (let i = 1; i < nesting; i++) this.push(trunc(this.g(5) - BigInt(8 * i), 3));
            this.push(tframe);
          }
          this.setG(5, tframe);
          this.setG(4, trunc(tframe - BigInt(8 * nesting), 3));
          break;
        }
        /* LEAVE: RSP := RBP; RBP := [RSP]. (Раньше сюда ошибочно входил ещё и
           pop RIP — «fused leave; ret». Реальный LEAVE RIP не меняет.) */
        case 0xc9: { this.rLo[4] = this.rLo[5]; this.rHi[4] = this.rHi[5];
                     this.popPair(5); break; }
        case 0xca: { const imm = BigInt(this.f16()); const ip = this.pop(); this.pop();   // RETF imm16: pop RIP, pop CS, RSP+=imm16
          this.rip = Number(BigInt.asUintN(64, ip));
          this.rsp = BigInt.asUintN(64, this.rsp + imm); break; }
        case 0xcb: { const ip = this.pop(); this.pop();                                    // RETFQ (RETF 64): pop RIP, pop CS (SDM)
          this.rip = Number(BigInt.asUintN(64, ip)); break; }   // CS отбрасываем (плоская модель)
        case 0xcc: return this.interrupt(3, this.instrStart);
        case 0xcd: return this.interrupt(this.f8(), this.instrStart);
        case 0xce: if (this.flags.of) return this.interrupt(4, this.instrStart); break;   // INTO
        case 0xd4: case 0xd5: this.unsup('BCD (0x' + b.toString(16) + ')'); break;
        case 0xcf: {                                        // IRETQ: RIP, CS, RFLAGS, RSP, SS (5 четверток, SDM)
          const ip = this.pop(); this.pop(); const f = this.pop();
          this.flags.cf = Number(f & 1n); this.flags.pf = Number((f >> 2n) & 1n);
          this.flags.af = Number((f >> 4n) & 1n); this.flags.zf = Number((f >> 6n) & 1n);
          this.flags.sf = Number((f >> 7n) & 1n); this.flags.df = Number((f >> 10n) & 1n);
          this.flags.of = Number((f >> 11n) & 1n);
          this.flags.if = Number((f >> 9n) & 1n);                  // IF из сохранённого образа
          const rspNew = this.pop(); this.pop();                   // RSP, SS — SS читается ДО
          this.rip = Number(BigInt.asUintN(64, ip));               // присваивания rsp, иначе
          this.rsp = BigInt.asUintN(64, rspNew);                   // pop(SS) сдвинет rsp на +8
          break;
        }
        case 0xd0: this.grpShift(0, b); break;
        case 0xd1: this.grpShift(0, b); break;
        case 0xd2: this.grpShift(1, b); break;
        case 0xd3: this.grpShift(1, b); break;
        case 0xd7: this.setG8(0, this.rd((this.g(0) + u(this.mem.readU8(Number(this.g(3) & MASK[3])))) & MASK[3], 0), false); break;
        case 0xd8: case 0xd9: case 0xda: case 0xdb: case 0xdc: case 0xdd: case 0xde: case 0xdf:
          /* x87: в UEFI-коде встречается только инициализация (finit/fldcw/fnstcw) и
           * регистровые формы без наблюдаемых side-эффектов для движка. FPU-состояние
           * не моделируется — разбираем ModRM (продвигаем RIP) и считаем NOP-ом.
           * Реальные вычисления (Shell %f и т.п.) дадут неверный результат, но не упадут. */
          this.modrm(); break;
        case 0xe0: case 0xe1: case 0xe2: {                      // LOOPNE / LOOPE / LOOP
          this.ps(this.rLo[1], this.rHi[1], 1, 0);
          this.rLo[1] = this._pl; this.rHi[1] = this._ph;
          const rel = (this.f8() << 24) >> 24;
          if ((this._pl | this._ph) !== 0 &&
              (b === 0xe2 || (b === 0xe0 ? this.flags.zf === 0 : this.flags.zf === 1))) this.rip += rel;
          break;
        }
        case 0xe3: { const rel = (this.f8() << 24) >> 24; if ((this.rLo[1] | this.rHi[1]) === 0) this.rip += rel; break; }
        case 0xe4: this.setG8(0, this.inPort(this.portImm(), 1), false); break;
        case 0xe5: { const i = this.opI(); this.setRegIdx(0, i, this.inPort(this.portImm(), SZ[i] >> 3)); break; }
        case 0xe6: this.outPort(this.portImm(), 1, this.g8(0, false)); break;
        case 0xe7: { const i = this.opI(); this.outPort(this.portImm(), SZ[i] >> 3, this.getRegIdx(0, i)); break; }
        case 0xe8: { const rel = Number(this.f32()) | 0; const t = this.rip + rel;   // цель — ПОСЛЕ rel32
          if (this.hostCalls.size && this.hostCalls.has(t)) { const s = this.callHost(t, true); if (s) return s; break; }
          if (this.probes.size) { const p = this.probes.get(t); if (p) p(this, t); }
          this.push(this.rip); this.rip = t; break; }
        case 0xe9: { const rel = Number(this.f32()) | 0; const t = this.rip + rel;
          if (this.hostCalls.size && this.hostCalls.has(t)) { const s = this.callHost(t, false); if (s) return s; break; }
          if (this.probes.size) { const p = this.probes.get(t); if (p) p(this, t); }
          this.rip = t; break; }
        case 0xea: this.unsup('JMP far'); break;
        case 0xeb: { const rel = (this.f8() << 24) >> 24; this.rip += rel; break; }  // rel читаем ДО прибавления (V8: lval вычисляется до RHS)
        case 0xec: this.setG8(0, this.inPort(this.portDx(), 1), false); break;
        case 0xed: { const i = this.opI(); this.setRegIdx(0, i, this.inPort(this.portDx(), SZ[i] >> 3)); break; }
        case 0xee: this.outPort(this.portDx(), 1, this.g8(0, false)); break;
        case 0xef: { const i = this.opI(); this.outPort(this.portDx(), SZ[i] >> 3, this.getRegIdx(0, i)); break; }
        case 0xf1: this.unsup('INT1'); break;
        case 0xf4: return this.hltInstruction();
        case 0xf5: this.flags.cf ^= 1; break;
        case 0xf6: case 0xf7: this.grp3(b); break;
        case 0xf8: this.flags.cf = 0; break;
        case 0xf9: this.flags.cf = 1; break;
        case 0xfa: this.flags.if = 0; break;
        case 0xfb: this.flags.if = 1; break;
        case 0xfc: this.flags.df = 0; break;
        case 0xfd: this.flags.df = 1; break;
        case 0xfe: {                                           // INC/DEC r/m8
          const m = this.modrm(), v = this.opN(m, 0);
          this.setOpN(m, 0, (m.reg & 7) === 0 ? this.incN(v, 0) : this.decN(v, 0)); break;
        }
        case 0xff: {                                           // INC/DEC/CALL/JMP/PUSH r/m
          const i = this.opI(), m = this.modrm(), op = m.reg & 7;
          switch (op) {
            case 0: case 1: {
              if (i === 3) {
                this.loadP(m);
                if (op === 0) this.incP(this._ml, this._mh); else this.decP(this._ml, this._mh);
                this.storeP(m);
              } else {
                const v = this.opN(m, i);
                this.setOpN(m, i, op === 0 ? this.incN(v, i) : this.decN(v, i));
              }
              break;
            }
            case 2: {
              this.loadP(m); const t = this._ml + this._mh * TWO32;
              if (this.hostCalls.size && this.hostCalls.has(t)) { const s = this.callHost(t, true); if (s) return s; break; }
              if (this.probes.size) { const p = this.probes.get(t); if (p) p(this, t); }
              this.pushNum(this.rip); this.rip = t; break;
            }
            case 3:                                                        // JMP far mem (сегмент игнорируется)
              this.mem.readPair(m.addr, this._p2);
              this.rip = this._p2[0] + this._p2[1] * TWO32; break;
            case 4: case 5: {                                              // JMP r/m
              this.loadP(m); const t = this._ml + this._mh * TWO32;
              if (this.hostCalls.size && this.hostCalls.has(t)) { const s = this.callHost(t, false); if (s) return s; break; }
              if (this.probes.size) { const p = this.probes.get(t); if (p) p(this, t); }
              this.rip = t; break;
            }
            case 6: this.loadP(m); this.pushP(this._ml, this._mh); break;
            default: this.unsup('FF /' + op); break;
          }
          break;
        }
        default: this.unsup('opcode 0x' + b.toString(16));
      }
      return null;
    }
    /* Фиксация кэширования после успешного декода (промах): байты уже лежат в
       слоте — их положил _fillSlot перед декодом, — остаются только тег и
       реестр страниц. Не кэшируются: инструкции через границу страницы
       (cold-fallback в f8/f16/f32/f64 сбрасывает _slot = -1, сюда не попадаем)
       и страницы из icNoCache. */
    _icPut(start, len) {
      const slot = this._slot;
      const off = start & 0xfff;
      if (off + len > 4096) return;
      const num = (start - off) / 4096;
      if (this.icNoCache.has(num)) return;
      this.icTag[slot] = start;
      let set = this.icPage.get(num);
      if (set) set.add(start);
      else { set = new Set([start]); this.icPage.set(num, set); this.mem.markCodePage(num); }
      if (set.size > 2048) {                       // трашинг слотов — смириться без кэша
        this.invalidatePage(num);
        this.icNoCache.add(num);
      }
    }

    /** Сброс всех записей кэша страницы (вызывается memory.js при записи в неё). */
    invalidatePage(num) {
      const set = this.icPage.get(num);
      if (!set) return;
      for (const t of set) {
        const s = icHash(t);
        if (this.icTag[s] === t) this.icTag[s] = -1;
      }
      this.icPage.delete(num);
    }

    /* --------------------- Хуки, дампы, служебное ----------------------- */
    /** Зарегистрировать хук на точный адрес исполнения: вызывается ТОЛЬКО при
        совпадении RIP, без стоимости на остальных инструкциях (см. _hookMode).
        Возврат строки — остановка шага, истины — инструкция пропущена. */
    addExecHook(addr, fn) {
      this._addrHooks.set(Number(addr), fn);
      this._syncHooks();
    }
    removeExecHook(addr) {
      if (this._addrHooks.delete(Number(addr))) this._syncHooks();
    }
    /* Пересчитать режим диспетчера хуков и компактный массив адресов
       (линейный scan быстрее Map при малом их числе). */
    _syncHooks() {
      const n = this._addrHooks.size;
      let m = this._execHook ? 4 : 0;
      if (n > 0) m |= n <= 8 ? 1 : 2;
      if (n > 0 && n <= 8) {
        const a = new Float64Array(n);
        let i = 0;
        for (const k of this._addrHooks.keys()) a[i++] = k;
        this._addrFast = a;
      }
      this._hookMode = m;
    }
    /* IN/OUT: width — ширина в байтах (1/2/4/8), это же значение уходит в hooks.io. */
    inPort(port, width) {                            // IN port -> BigInt
      const p = Number(BigInt(port) & 0xffffn);
      const h = this.hooks.io;
      let v = 0n;
      if (h) { const r = h(p, width, 0n, false); if (r !== undefined && r !== null) v = BigInt(r); }
      else if (this.hooks.unsupported) { /* порт не поддержан хостом -> 0 */ }
      return v & ((1n << BigInt(width << 3)) - 1n);
    }
    outPort(port, width, value) {
      const p = Number(BigInt(port) & 0xffffn);
      if (this.hooks.io) this.hooks.io(p, width, BigInt(value) & ((1n << BigInt(width << 3)) - 1n), true);
    }
    portImm() { return u(this.f8()); }
    portDx() { return this.g(2) & 0xffffn; }

    interrupt(n, rip) {
      if (this.hooks.int && this.hooks.int(this, n, rip)) return null;
      throw new CpuHalt('int ' + n + ' @0x' + BigInt(rip).toString(16));
    }
    hltInstruction() {
      if (this.hooks.hlt && this.hooks.hlt(this)) return null;
      return 'hlt';
    }

    /* ---------- host-вызовы: адреса гостя, реализованные на JS ----------
     * Гость (реальный код EDK2) делает call/jmp на зарегистрированный адрес;
     * аргументы — по MS x64 ABI (RCX/RDX/R8/R9). fn(cpu, hc):
     *   undefined  — обычное завершение (для call: ret по сохранённому адресу);
     *   строка     — останов выполнения с причиной;
     *   fn может сам установить cpu.rip (например, для перенаправления).       */
    hostCall(addr, fn, name) {
      const a = Number(addr);
      this.hostCalls.set(a, { fn, name: name || ('host@' + a.toString(16)) });
      /* JIT: блоки, скомпилированные до первой регистрации, проверок не содержат —
       * сбрасываем кэш, дальше компиляция видит _hcAny и встраивает проверки. */
      if (!this._hcAny) { this._hcAny = true; if (this.jit) this.jit._flush(); }
      return a;
    }
    /* ---------- зонды (probes): наблюдение за call/jmp без вмешательства ----------
     * fn(cpu, target) вызывается ПЕРЕД передачей управления; возвращаемое значение
     * игнорируется, исполнение продолжается как обычно. Назначение: регистрация
     * установок EFI-протоколов (js/modules.js). Когда зондов нет, оверхед —
     * одна проверка Map.size на call/jmp. Самозапрет хендлера: cpu.probes.delete(t). */
    probeCall(addr, fn) {
      this.probes.set(Number(addr), fn);
      if (!this._hcAny) { this._hcAny = true; if (this.jit) this.jit._flush(); }
    }
    callHost(addr, isCall) {
      const hc = this.hostCalls.get(Number(addr));
      const retAddr = this.rip;                    // сразу за инструкцией call/jmp
      if (isCall) this.push(retAddr);
      const r = hc.fn(this, hc);
      if (typeof r === 'string') return r;         // причина остановки
      /* MS x64 ABI: возврат host-обработчика кладём в RAX (если сам хендлер его не задал) */
      if (r !== undefined && r !== null) this.r[0] = BigInt.asUintN(64, BigInt(r));
      if (this.rip !== retAddr) return null;       // хост сам задал rip
      if (isCall) { this.rip = Number(BigInt.asUintN(64, this.pop())); return null; }
      return 'host-jmp-no-return ' + hc.name;
    }

    /* Незвестный опкод: дамп + хук (хук может проскочить, установив rip). */
    unsup(msg) {
      const bytes = [];
      for (let k = 0; k < 12; k++) {
        try { bytes.push(this.mem.readU8(this.instrStart + k)); }
        catch (e) { break; }
      }
      const err = new UnsupportedOpcode(msg, { rip: this.instrStart, bytes, op: msg });
      if (this.hooks.unsupported && this.hooks.unsupported(this, err)) return;
      throw err;
    }

    dump() {
      const n = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
        'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15'];
      const hx = (v) => BigInt.asUintN(64, BigInt(v)).toString(16).padStart(16, '0');
      const f = this.flags;
      let s = 'RIP=' + hx(this.rip) + '  ' +
        ['cf', 'pf', 'af', 'zf', 'sf', 'df', 'of'].map((k) => k.toUpperCase() + '=' + (f[k] | 0)).join(' ') + '\n';
      for (let i = 0; i < 16; i += 2) {
        s += '  ' + n[i].padStart(3) + '=' + hx(this.r[i]) + '   ' + n[i + 1].padStart(3) + '=' + hx(this.r[i + 1]) + '\n';
      }
      return s;
    }

    /* ------------------------------ Карта 0x0F --------------------------- */
    map0f() {
      const b = this.f8();
      switch (b) {
        case 0x05:                                           // SYSCALL
          if (this.hooks.syscall && this.hooks.syscall(this)) return null;
          this.unsup('0F 05 SYSCALL'); break;
        case 0x06: case 0x07: case 0x0a: this.unsup('0F ' + h2(b)); break;
        case 0x08: case 0x09: break;                      // INVD/WBINVD — NOP
        case 0x00: this.modrm(); break;                   // SLDT/STR/LLDT/LTR/VERR/VERW — NOP (плоская модель)
        case 0x01: {                                      // Таблицы дескрипторов, XGETBV, RDTSCP, MONITOR/MWAIT
          const m = this.modrm();
          if (m.rmIsReg) {
            const r7 = m.reg & 7, rm7 = m.rm & 7;
            if (r7 === 2 && rm7 === 0) { this.setG(0, 3n); this.setG(2, 0n); break; }  // XGETBV ECX=0: XMM|YMM без AVX512... см. примечание
            if (r7 === 3 && rm7 === 0) break;                                          // XSETBV — игнорируем
            if (r7 === 7 && rm7 === 0) {                                               // RDTSCP
              const t = this.hooks.rdtsc ? BigInt(this.hooks.rdtsc(this)) : u(this.counter);
              this.setG(0, t & MASK[2]); this.setG(2, (t >> 32n) & MASK[2]); this.setG(1, 0n);
              break;
            }
            if (r7 === 7 && (rm7 === 1 || rm7 === 2)) break;                           // MONITOR/MWAIT — NOP
            if (r7 === 4 && rm7 === 0) {                                               // SMSW r16
              const cr0 = trunc(this.crReg ? this.crReg[0] : 0x80050033n, 1);
              this.setRegIdx(m.rm, 1, cr0); break;
            }
            this.unsup('0F 01 /' + r7 + ' mod=3'); break;
          }
          const op = m.reg & 7, a = m.addr;
          if (op <= 3) {                                                     // SGDT/SIDT/LGDT/LIDT
            const dt = (op & 1) ? (this.idtr || (this.idtr = { base: 0n, limit: 0 }))
                                : (this.gdtr || (this.gdtr = { base: 0n, limit: 0 }));
            const blen = this.opSize === 1 ? 4 : 8;
            if (op < 2) {
              this.mem.writeU16(a, dt.limit & 0xffff);
              for (let k = 0; k < blen; k++) this.mem.writeU8(a + 2 + k, Number((dt.base >> BigInt(8 * k)) & 0xffn));
            } else {
              dt.limit = this.mem.readU16(a);
              let base = 0n;
              for (let k = 0; k < blen; k++) base |= BigInt(this.mem.readU8(a + 2 + k)) << BigInt(8 * k);
              dt.base = base;
            }
            break;
          }
          if (op === 6 || op === 7) break;               // LMSW / INVLPG — ignore
          this.unsup('0F 01 /' + op); break;
        }
        case 0x0b: throw new CpuHalt('UD2 @0x' + this.instrStart.toString(16));
        case 0x0d: case 0x1f: this.modrm(); break;            // PREFETCH / NOP многобайтный
        case 0x1e: this.modrm(); break;                      // ENDBR64 (F3 0F 1E FA) и NOP
        case 0x20: case 0x21: case 0x22: case 0x23: {         // MOV CRn/DRn
          // Интерпретатор всегда в long mode с identity-адресацией; контроль
          // страниц/отладки не реализуем — значения CR/DR просто храним.
          const m = this.modrm();
          const cr = m.reg & 15;
          const isDr = (b === 0x21 || b === 0x23);
          const store = isDr ? (this.dr || (this.dr = new Array(16).fill(0n))) : (this.crReg || (this.crReg = new Array(16).fill(0n)));
          if (!isDr && cr === 0 && store[0] === 0n) store[0] = 0x80050033n;
          if (!isDr && cr === 4 && store[4] === 0n) store[4] = 0x668n; // PSE|PAE|PGE|OSFXSR|OSXMMEXCPT
          if (b === 0x20 || b === 0x21) this.setRegIdx(m.rm, 3, u(store[cr] || 0n));  // GPR — в rm-поле (не reg!)
          else { store[cr] = BigInt.asUintN(64, this.getOp(m, 3)); if (cr === 8) this.cr8 = Number(store[8] & 0xffn); }
          break;
        }
        case 0x30: {                                          // WRMSR: ECX=индекс, RDX:RAX = значение
          const idx = Number(this.g(1) & 0xffffffffn);
          const val = ((this.g(2) & 0xffffffffn) << 32n) | (this.g(0) & 0xffffffffn);
          if (this.hooks.wrmsr) this.hooks.wrmsr(this, idx, val);
          break;
        }
        case 0x31: {                                         // RDTSC
          const t = this.hooks.rdtsc ? BigInt(this.hooks.rdtsc(this)) : u(this.counter);
          this.setG(0, t & MASK[2]); this.setG(2, (t >> 32n) & MASK[2]); break;
        }
        case 0x32: {                                          // RDMSR: ECX=индекс -> RDX:RAX
          const idx = Number(this.g(1) & 0xffffffffn);
          let v = 0n;
          if (this.hooks.rdmsr) v = BigInt(this.hooks.rdmsr(this, idx) || 0);
          v = BigInt.asUintN(64, v);
          this.setG(0, v & MASK[2]); this.setG(2, (v >> 32n) & MASK[2]);
          break;
        }
        case 0x33: this.unsup('0F 33 GETSEC'); break;
        case 0x38: return this.sse38();                     // Эскейп 0F 38: SSSE3/SSE4.1/SSE4.2
        case 0x3a: return this.sse3a();                     // Эскейп 0F 3A: SSE4.1 (PALIGNR, ROUND*, P*EXT/INS*)
        case 0x34: case 0x35: case 0x37: this.unsup('0F ' + h2(b)); break;
        case 0x40: case 0x41: case 0x42: case 0x43: case 0x44: case 0x45: case 0x46: case 0x47:
        case 0x48: case 0x49: case 0x4a: case 0x4b: case 0x4c: case 0x4d: case 0x4e: case 0x4f: {
          const i = this.opI(), m = this.modrm();            // CMOVcc
          if (this.cond(b & 15)) {
            if (i === 3) { this.loadP(m); this.rLo[m.reg] = this._ml; this.rHi[m.reg] = this._mh; }
            else this.setRegN(m.reg, i, this.opN(m, i));
          }
          break;
        }
        case 0x80: case 0x81: case 0x82: case 0x83: case 0x84: case 0x85: case 0x86: case 0x87:
        case 0x88: case 0x89: case 0x8a: case 0x8b: case 0x8c: case 0x8d: case 0x8e: case 0x8f:
          this.jcc(b & 15, this.f32() | 0); break;   // rel32: знаковое int32 (f32 -> uint32 Number, |0 знакомает)
        case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
        case 0x98: case 0x99: case 0x9a: case 0x9b: case 0x9c: case 0x9d: case 0x9e: case 0x9f: {
          const m = this.modrm();                            // SETcc r/m8
          this.setOpN(m, 0, this.cond(b & 15) ? 1 : 0); break;
        }
        case 0xa0: this.push(0x1000n); break;                 // PUSH FS
        case 0xa1: this.pop(); break;                         // POP FS
        case 0xa2:                                           // CPUID
          if (this.hooks.cpuid) this.hooks.cpuid(this);
          else { this.setG32(0, 0); this.setG32(1, 0); this.setG32(2, 0); this.setG32(3, 0); }
          break;
        case 0xa3: {                                         // BT r/m, r
          const i = this.opI(), m = this.modrm();
          this.setOp(m, i, this.bitOp(4, this.getOp(m, i), this.getRegIdx(m.reg, i), i, false)); break;
        }
        case 0xa4: {                                         // SHLD r/m, r, imm8
          const i = this.opI(), m = this.modrm(1), c = Number(this.f8() & 31);
          this.setOp(m, i, this.shld(this.getOp(m, i), this.getRegIdx(m.reg, i), c, i)); break;
        }
        case 0xa8: this.push(0x1000n); break;                 // PUSH GS
        case 0xa9: this.pop(); break;                         // POP GS
        case 0xaa: this.unsup('0F AA RSM'); break;
        case 0xab: {                                         // BTS r/m, r
          const i = this.opI(), m = this.modrm();
          this.setOp(m, i, this.bitOp(5, this.getOp(m, i), this.getRegIdx(m.reg, i), i, true)); break;
        }
        case 0xac: {                                         // SHRD r/m, r, imm8
          const i = this.opI(), m = this.modrm(1), c = Number(this.f8() & 31);
          this.setOp(m, i, this.shrd(this.getOp(m, i), this.getRegIdx(m.reg, i), c, i)); break;
        }
        case 0xad: {                                         // SHRD r/m, r, CL
          const i = this.opI(), m = this.modrm(), c = Number(this.g8(1, false) & 31n);
          this.setOp(m, i, this.shrd(this.getOp(m, i), this.getRegIdx(m.reg, i), c, i)); break;
        }
        case 0xae: {                                         // LFENCE/MFENCE/SFENCE, LDMXCSR/STMXCSR, CLFLUSH, FXSAVE/FXRSTOR
          const m = this.modrm(), op = m.reg & 7;
          if (!m.rmIsReg) {
            const a = m.addr;
            if (op === 2) { this.mxcsr = this.mem.readU32(a); break; }      // LDMXCSR
            if (op === 3) { this.mem.writeU32(a, this.mxcsr >>> 0); break; } // STMXCSR
            if (op === 0 || op === 4) {                                     // FXSAVE / XSAVE (XCR0 игнорируем)
              this.mem.writeU16(a, 0x037f);                                  // FCW (x87 не моделируем)
              this.mem.writeU16(a + 2, 0);                                   // FSW
              this.mem.writeU8(a + 4, 0xff);                                 // FTW (abridged): все пусты
              for (let k = 5; k < 24; k++) this.mem.writeU8(a + k, 0);       // rsvd/FOP/FIP/FDP
              this.mem.writeU32(a + 24, this.mxcsr >>> 0);
              this.mem.writeU32(a + 28, 0xffff);                             // MXCSR_MASK
              for (let k = 32; k < 160; k++) this.mem.writeU8(a + k, 0);     // ST0-7
              for (let i = 0; i < 16; i++) this.mem.writeBytes(a + 160 + 16 * i, this.xmm[i].u8);
              for (let k = 416; k < 512; k++) this.mem.writeU8(a + k, 0);    // reserved
              break;
            }
            if (op === 1 || op === 5) {                                     // FXRSTOR / XRSTOR
              this.mxcsr = this.mem.readU32(a + 24) >>> 0;
              for (let i = 0; i < 16; i++) this.xmm[i].u8.set(this.mem.readBytes(a + 160 + 16 * i, 16));
              break;
            }
            if (op === 6 || op === 7) break;                                // CLFLUSH/CLFLUSHOPT — NOP
            this.unsup('0F AE /' + op);
          }
          break;                                              // LFENCE/MFENCE/SFENCE — NOP
        }
        case 0xaf: {                                         // IMUL r, r/m
          const i = this.opI(), m = this.modrm();
          if (i <= 2) this.imul2N(m.reg, this.opN(m, i), i);
          else this.imul2(m.reg, this.getOp(m, i), i);
          break;
        }
        case 0xb0: case 0xb1: {                              // CMPXCHG r/m, r
          const i = b === 0xb0 ? 0 : this.opI(), m = this.modrm();
          const acc = this.getRegIdx(0, i), rm = this.getOp(m, i);
          const eq = ((acc ^ rm) & MASK[i]) === 0n;
          this.alu(7, acc, rm, i);        // флаги — как от CMP acc, rm (CF/OF/AF/PF/SF/ZF)
          if (eq) this.setOp(m, i, this.getRegIdx(m.reg, i)); else this.setRegIdx(0, i, rm);
          break;
        }
        case 0xb3: {                                         // BT r/m, imm8
          const i = this.opI(), m = this.modrm(1);
          this.bitOp(4, this.getOp(m, i), u(this.f8()), i, false); break;
        }
        case 0xb6: case 0xb7: {                              // MOVZX
          const m = this.modrm(), i = this.opI();
          this.setRegN(m.reg, i, b === 0xb6 ? this.opN(m, 0) : this.opN(m, 1)); break;
        }
        case 0xba: {                                         // BT/BTS/BTR/BTC r/m, imm8
          const i = this.opI(), m = this.modrm(1), op = m.reg & 7;
          const src = this.getOp(m, i), imm = u(this.f8());
          if (op === 4) this.bitOp(4, src, imm, i, false);
          else if (op === 5) this.setOp(m, i, this.bitOp(5, src, imm, i, true));
          else if (op === 6) this.setOp(m, i, this.bitOp(6, src, imm, i, true));
          else if (op === 7) this.setOp(m, i, this.bitOp(7, src, imm, i, true));
          else this.unsup('0F BA /' + op);
          break;
        }
        case 0xbc: {                                         // BSF (F3: TZCNT)
          const i = this.opI(), m = this.modrm(), src = this.getOp(m, i);
          if (this.rep === 1) {                              // TZCNT: dst=количество младших нулей
            const n = SZ[i]; let pos = 0;
            while (pos < n && ((src >> BigInt(pos)) & 1n) === 0n) pos++;
            this.setRegIdx(m.reg, i, u(pos));
            this.flags.zf = src === 0n ? 1 : 0; this.flags.cf = this.flags.zf;
            this.flags.of = 0; this.flags.sf = 0; this.flags.af = 0; this.flags.pf = 0;
          } else {                                           // BSF: dst не определен при src=0
            this.flags.cf = 0; this.flags.of = 0; this.flags.sf = 0;
            this.flags.af = 0; this.flags.pf = 0; this.flags.zf = 1;
            if (src !== 0n) {
              let pos = 0;
              while (((src >> BigInt(pos)) & 1n) === 0n) pos++;
              this.flags.zf = 0; this.setRegIdx(m.reg, i, u(pos));
            }
          }
          break;
        }
        case 0xbd: {                                         // BSR (F3: LZCNT)
          const i = this.opI(), m = this.modrm(), src = this.getOp(m, i) & MASK[i];
          const n = SZ[i];
          if (this.rep === 1) {                              // LZCNT: dst = n-1 - позиция старшего set-бита
            let pos = n - 1;
            while (pos >= 0 && ((src >> BigInt(pos)) & 1n) === 0n) pos--;
            this.setRegIdx(m.reg, i, u(n - 1 - pos));
            this.flags.zf = src === 0n ? 1 : 0; this.flags.cf = this.flags.zf;
            this.flags.of = 0; this.flags.sf = 0; this.flags.af = 0; this.flags.pf = 0;
          } else {                                           // BSR: dst не определен при src=0
            this.flags.cf = 0; this.flags.of = 0; this.flags.sf = 0;
            this.flags.af = 0; this.flags.pf = 0; this.flags.zf = 1;
            if (src !== 0n) {
              let pos = n - 1;
              while (((src >> BigInt(pos)) & 1n) === 0n) pos--;
              this.flags.zf = 0; this.setRegIdx(m.reg, i, u(pos));
            }
          }
          break;
        }
        case 0xb8: {                                         // F3 0F B8 = POPCNT
          if (this.rep !== 1) { this.unsup('0F B8'); break; }
          const i = this.opI(), m = this.modrm();
          let v = this.getOp(m, i) & MASK[i], c = 0;
          while (v !== 0n) { if (v & 1n) c++; v >>= 1n; }
          this.flags.zf = c === 0 ? 1 : 0;
          this.setRegIdx(m.reg, i, u(c)); break;
        }
        case 0xbe: case 0xbf: {                              // MOVSX
          const m = this.modrm(), i = this.opI();
          const s = b === 0xbe ? (this.opN(m, 0) << 24) >> 24 : (this.opN(m, 1) << 16) >> 16;
          if (i === 3) { this.rLo[m.reg] = s >>> 0; this.rHi[m.reg] = s < 0 ? 0xffffffff : 0; }
          else this.setRegN(m.reg, i, s >>> 0);
          break;
        }
        case 0xc0: case 0xc1: {                              // XADD r/m, r
          const i = b === 0xc0 ? 0 : this.opI(), m = this.modrm();
          const rm = this.getOp(m, i), rg = this.getRegIdx(m.reg, i);
          const sum = this.alu(0, rm, rg, i);
          this.setOp(m, i, sum); this.setRegIdx(m.reg, i, rm); break;
        }
        case 0xc6: this.sse(b); break;                       // F3 0F C6 = RDRAND/SHUFPS — в sse()
        case 0xc7: {                                         // GROUP8: RDRAND/RDSEED, CMPXCHG8B/16B, XSAVE*
          const m = this.modrm();
          if (m.rmIsReg) {
            const i = this.opI();
            if (this.rep === 1 && (m.reg & 7) === 6) {
              const r = this.hooks.rdrand ? BigInt(this.hooks.rdrand(this)) : 1n;
              this.setRegIdx(m.reg, i, trunc(r, i)); this.flags.cf = 1; break;
            }
            if ((m.reg & 7) === 7) { this.flags.cf = 1; break; }  // RDSEED -> всегда «успех»
            this.unsup('0F C7 /' + (m.reg & 7) + ' mod=3'); break;
          }
          const g8 = m.reg & 7;
          if (g8 === 1 || (g8 === 2 && this.rex.w)) {          // CMPXCHG8B / CMPXCHG16B
            const a = m.addr, is16 = g8 === 2;
            const lo = this.mem.readU64(a);
            const hi = is16 ? this.mem.readU64(a + 8) : 0n;
            const memv = (hi << 64n) | lo, ref = (this.r[2] << 64n) | this.r[0];  // RDX:RAX
            const diff = (ref - memv) & MASK128;
            this.flags.zf = ref === memv ? 1 : 0;
            this.flags.cf = ref < memv ? 1 : 0;
            this.flags.sf = Number((diff >> 127n) & 1n);
            this.setPF(diff);
            this.flags.of = Number((((ref ^ memv) & (ref ^ diff)) >> 127n) & 1n);
            this.flags.af = 0;
            if (ref === memv) {
              this.mem.writeU64(a, this.r[3]);                 // RCX:RBX -> m
              if (is16) this.mem.writeU64(a + 8, this.r[1]);
            } else {
              this.setG(0, lo);                                // m -> RAX(:RDX)
              if (is16) this.setG(2, hi);
            }
            break;
          }
          if (g8 === 3 || g8 === 7) this.unsup('0F C7 /' + g8);
          break;                                              // XSAVE/XRSTOR-варианты — NOP
        }
        case 0xc8: case 0xc9: case 0xca: case 0xcb: case 0xcc: case 0xcd: case 0xce: case 0xcf: {
          const i = this.opI(), r = (b - 0xc8) | (this.rex.b << 3);   // BSWAP
          const v = this.g(r);
          let out = 0n;
          for (let k = 0; k < SZ[i]; k += 8) out = (out << 8n) | ((v >> BigInt(k)) & 0xffn);
          this.setRegIdx(r, i, out); break;
        }
        default: return this.sse(b);
      }
      return null;
    }
    /* ============================ SSE2 подмножество ======================= */
    /* Байты операнда: регистр -> ссылка на 16 байт XMM; память -> общий scratch
       _scr16 (без аллокации на инструкцию). Старшие за len байты обнуляются,
       как и в старом варианте с new Uint8Array(16). Не вложенный: один операнд
       на слот, потребляется до следующей выборки. */
    srcX(m, len) {
      if (m.rmIsReg) return this.xmm[m.rm].u8;
      const out = this._scr16;
      this.mem.readInto(m.addr, len, out, 0);
      if (len < 16) out.fill(0, len, 16);
      return out;
    }
    stX(n, addr, len) {
      this.mem.writeBytes(addr, this.xmm[n].u8, 0, len);
    }
    /* Lane-операция: count лан по LANE[kind][0] байт, dst — номер XMM. */
    laneBin(dst, srcBytes, kind, count, fn) {
      const sz = LANE[kind][0], g = LANE[kind][1], s = LANE[kind][2];
      const d = this.xmm[dst].dv;
      const sd = srcBytes._dv;
      for (let i = 0; i < count; i++) { const o = i * sz; s(d, o, fn(g(d, o), g(sd, o))); }
    }
    laneUn(dst, kind, count, fn) {
      const sz = LANE[kind][0], g = LANE[kind][1], s = LANE[kind][2];
      const d = this.xmm[dst].dv;
      for (let i = 0; i < count; i++) { const o = i * sz; s(d, o, fn(g(d, o))); }
    }
    /* Копирование len байт из srcBytes в lane-начало XMM (старшие сохраняются). */
    cpLo(dst, srcBytes, len) {
      const d = this.xmm[dst].u8;
      for (let i = 0; i < len; i++) d[i] = srcBytes[i];
    }
    /* Флаги для COMIS/UCOMIS. */
    cmpFloat(a, b) {
      const f = this.flags;
      f.af = 0; f.sf = 0; f.of = 0;
      if (Number.isNaN(a) || Number.isNaN(b)) { f.zf = 1; f.pf = 1; f.cf = 1; }
      else if (a < b) { f.zf = 0; f.pf = 0; f.cf = 1; }
      else if (a > b) { f.zf = 0; f.pf = 0; f.cf = 0; }
      else { f.zf = 1; f.pf = 0; f.cf = 0; }
    }
    /* Предикаты CMPPS/CMPPD (imm8). */
    static cmpPred(p, a, b) {
      const un = Number.isNaN(a) || Number.isNaN(b);
      switch (p & 7) {
        case 0: return a === b;
        case 1: return a < b;
        case 2: return a <= b;
        case 3: return un;
        case 4: return !un ? a !== b : true;
        case 5: return un ? true : !(a < b);
        case 6: return un ? true : !(a <= b);
        default: return !un;
      }
    }
    /* Плавающая арифметика: kind 'f32'|'f64', count лан (1 — scalar). */
    fpOp(dst, srcBytes, kind, count, fn) { this.laneBin(dst, srcBytes, kind, count, fn); }

    /* Чтение XMM-источника как скаляра (lane0). */
    lane0(n, kind) { return LANE[kind][1](this.xmm[n].dv, 0); }

    sse(b) {
      const P = this.opSize ? 0x66 : (this.rep === 1 ? 0xf3 : this.rep === 2 ? 0xf2 : 0);
      switch (b) {
        case 0x10: case 0x11: {                       // MOVUPS/MOVSS/MOVUPD/MOVSD
          const m = this.modrm(), x = m.reg;
          const len = (P === 0 || P === 0x66) ? 16 : (P === 0xf3 ? 4 : 8);
          if (b === 0x10) {                            // load
            const s = this.srcX(m, len);
            if (len === 16) this.xmm[x].u8.set(s); else this.cpLo(x, s, len);
          } else {                                     // store
            if (m.rmIsReg) this.cpLo(m.rm, this.xmm[x].u8, len);
            else this.stX(x, m.addr, len);
          }
          break;
        }
        case 0x12: {                                   // MOVLPD/MOVLPS load, F3=MOVQ
          const m = this.modrm(), x = m.reg;
          if (P === 0xf3) {                             // MOVQ: low 8, верх обнуляется
            const s = this.srcX(m, 8);
            const d = this.xmm[x].u8;
            d.fill(0); this.cpLo(x, s, 8);
          } else if (m.rmIsReg) {                       // low 8 -> low 8, прочее как есть
            this.cpLo(x, this.xmm[m.rm].u8, 8);
          } else { this.cpLo(x, this.srcX(m, 8), 8); }
          break;
        }
        case 0x13: {                                   // MOVLPD/MOVLP store low 8
          const m = this.modrm();
          if (!m.rmIsReg) this.stX(m.reg, m.addr, 8); else this.unsup('0F 13 reg,reg');
          break;
        }
        case 0x14: case 0x15: {                        // UNPCKLPS/PD, UNPCKHPS/PD
          const m = this.modrm(), x = m.reg;
          const lane = (P === 0x66) ? 8 : 4;            // размер lane
          const lanesN = 16 / lane, half = lanesN / 2;
          const q = (b === 0x14) ? 0 : 1;               // 0 — низ, 1 — верх
          const s = this.srcX(m, 16);
          const cur = this.xmm[x].u8;                   // снимок dst (может быть источником)
          const tmp = this._snap16;
          tmp.set(cur);
          for (let i = 0; i < half; i++) {
            const di = i * 2;
            const si = q * half + i;
            for (let k = 0; k < lane; k++) {
              if (di < 16) cur[di * lane + k] = tmp[si * lane + k];
              if (di + 1 < 16) cur[(di + 1) * lane + k] = s[si * lane + k];
            }
          }
          break;
        }
        case 0x16: {                                   // MOVHPD/MOVHPS load, F2=MOVDDUP, F3=MOVSLDUP
          const m = this.modrm(), x = m.reg;
          if (P === 0xf2) {                             // MOVDDUP: обе четверти = src[63:0]
            const s = this.srcX(m, 8);
            const d = this.xmm[x].u8;
            d.set(s.subarray(0, 8), 0);
            d.set(s.subarray(0, 8), 8);
          } else if (P === 0xf3) {                      // MOVSLDUP: dword-ы дублируются
            const s = this.srcX(m, 16);
            const d = this.xmm[x].u8;
            d.set(s);
            d[4] = s[0]; d[5] = s[1]; d[6] = s[2]; d[7] = s[3];
            d[12] = s[8]; d[13] = s[9]; d[14] = s[10]; d[15] = s[11];
          } else if (m.rmIsReg) {                       // MOVHLPS: dst[127:64] = src[63:0]
            const s = this.xmm[m.rm].u8, d = this.xmm[x].u8;
            for (let k = 0; k < 8; k++) d[8 + k] = s[k];
          } else {                                       // MOVHPD/MOVHPS: dst[127:64] = mem[63:0]
            this.cpLo2(x, this.srcX(m, 8), 8, 8);
          }
          break;
        }
        case 0x17: {                                   // MOVHPS/MOVHPD store (верхние 8 байт)
          const m = this.modrm();
          if (m.rmIsReg) { this.unsup('0F 17 reg,reg'); break; }
          const addr = m.addr;
          const src = this.xmm[m.reg].u8;
          this.mem.writeBytes(addr, src.subarray(8, 16));
          break;
        }
        case 0x28: case 0x29: {                         // MOVAPS/MOVAPD load/store
          const m = this.modrm();
          if (b === 0x28) { const s = this.srcX(m, 16); this.xmm[m.reg].u8.set(s); }
          else if (m.rmIsReg) this.xmm[m.rm].u8.set(this.xmm[m.reg].u8);
          else this.stX(m.reg, m.addr, 16);
          break;
        }
        case 0x2B: {                                     // MOVNTS — обычная запись
          const m = this.modrm();
          if (m.rmIsReg) this.unsup('0F 2B reg'); else this.stX(m.reg, m.addr, 16);
          break;
        }
        case 0x2A: {                                     // CVTSI2SS/CVTSI2SD
          if (P !== 0xf3 && P !== 0xf2) { this.unsup('0F 2A (CVTMM2PS — MMX)'); break; }
          const i = this.rex.w ? 3 : 2, m = this.modrm();
          const v = signed(this.getOp(m, i), i);
          const kind = P === 0xf2 ? 'f64' : 'f32';
          LANE[kind][2](this.xmm[m.reg].dv, 0, Number(v));
          break;
        }
        case 0x2C: case 0x2D: {                          // CVTTSS2SI / CVTSS2SI (+sd)
          const kind = P === 0xf2 ? 'f64' : 'f32';
          const m = this.modrm();
          const s = this.srcX(m, kind === 'f64' ? 8 : 4);
          const a = LANE[kind][1](s._dv, 0);
          let r;
          if (Number.isNaN(a)) r = null;
          else if (!Number.isFinite(a)) r = null;
          else r = b === 0x2C ? Math.trunc(a) : Math.round(a);
          const i = this.rex.w ? 3 : 2;
          const max = i === 3 ? 9223372036854775807n : 2147483647n;
          const min = i === 3 ? -9223372036854775808n : -2147483648n;
          let bv;
          if (r === null) bv = min;
          else { const t = BigInt(Math.trunc(r)); bv = t > max || t < min ? min : t; }
          this.setRegIdx(m.reg, i, trunc(bv, i));
          break;
        }
        case 0x2E: case 0x2F: {                          // COMIS/UCOMIS (ps/ss, pd/sd)
          const kind = (P === 0x66) ? 'f64' : 'f32';
          const m = this.modrm();
          const s = this.srcX(m, (P === 0x66 || P === 0xf2) ? 8 : 4);
          const sd = s._dv;
          this.cmpFloat(this.lane0(m.reg, kind), LANE[kind][1](sd, 0));
          break;
        }
        case 0x50: {                                     // MOVMSKPS / MOVMSKPD
          const kind = P === 0x66 ? 'f64' : 'f32';
          const n = P === 0x66 ? 2 : 4;
          const m = this.modrm();
          if (!m.rmIsReg) { this.unsup('MOVMSK mem'); break; }
          let mask = 0;
          for (let i = 0; i < n; i++) {
            const v = LANE[kind][1](this.xmm[m.rm].dv, i * LANE[kind][0]);
            if (Object.is(v, -0) || v < 0) mask |= (1 << i);
          }
          this.setG32(m.reg, u(mask));
          break;
        }
        case 0x51:                                       // SQRT
          this.fpArith(b, P); break;
        case 0x52: case 0x53: {                          // RSQRTPS/RCPPS — уточнённые
          const kind = (P === 0xf2 || P === 0x66) ? 'f64' : 'f32';
          const m = this.modrm();
          const cnt = P === 0xf3 ? 1 : (P === 0xf2 ? 1 : (kind === 'f64' ? 2 : 4));
          const s = this.srcX(m, cnt * LANE[kind][0] === 16 ? 16 : Math.max(cnt * LANE[kind][0], 4));
          this.laneBin(m.reg, s, kind, cnt, (a, bb) => (b === 0x52 ? 1 / Math.sqrt(bb) : 1 / bb));
          break;
        }
        case 0x54: case 0x55: case 0x56: case 0x57: {        // AND/ANDN/OR/XOR (побитово, 64-бит lanes)
          const m = this.modrm(), s = this.srcX(m, 16);
          const d = this.xmm[m.reg].dv;
          const sd = s._dv;
          const idv = this._snapDV;
          this._snap16.set(this.xmm[m.reg].u8);        // снимок dst
          const bit = (xv, sv) => (b === 0x54 ? xv & sv : b === 0x55 ? ((~xv) & MASK[3]) & sv
                                 : b === 0x56 ? xv | sv : xv ^ sv);
          for (let q = 0; q < 2; q++) {
            if (q === 1 && (P === 0xf3 || P === 0xf2)) continue;   // ANDN/AND/OR/XOR ss/sd: верх не меняется
            const xv = idv.getBigUint64(q * 8, true);
            const sv = sd.getBigUint64(q * 8, true);
            const r = P === 0xf3 ? ((xv & 0xffffffff00000000n) | (bit(xv, sv) & 0xffffffffn)) : bit(xv, sv);
            d.setBigUint64(q * 8, r & MASK[3], true);
          }
          break;
        }
        case 0x58: case 0x59: case 0x5C: case 0x5E: case 0x5D: case 0x5F:
          this.fpArith(b, P); break;
        case 0x5A: {                                     // CVTPS2PD / CVTPD2PS / CVTSS2SD / CVTSD2SS
          const m = this.modrm(), d = this.xmm[m.reg].dv;
          if (P === 0xf3) { const v = this.lane0(m.reg, 'f32'); LANE.f64[2](d, 0, v); }
          else if (P === 0xf2) { const v = this.lane0(m.reg, 'f64'); LANE.f32[2](d, 0, v); }
          else if (P === 0x66) {                          // CVTPD2PS: 2xf64 -> 2xf32 (низ)
            const r0 = d.getFloat64(0, true), r1 = d.getFloat64(8, true);
            d.setFloat32(0, r0, true); d.setFloat32(4, r1, true);
          } else {                                        // CVTPS2PD: 2xf32 (низ src) -> 2xf64
            const s = this.srcX(m, 8);
            const sd = s._dv;
            d.setFloat64(0, sd.getFloat32(0, true), true);
            d.setFloat64(8, sd.getFloat32(4, true), true);
          }
          break;
        }
        case 0x5B: {                                     // CVTDQ2PS (66) / CVTTPS2DQ (F3)
          const m = this.modrm(), s = this.srcX(m, 16);
          const sd = s._dv, d = this.xmm[m.reg].dv;
          for (let i = 0; i < 4; i++) {
            if (P === 0xf3) d.setInt32(i * 4, Math.trunc(sd.getFloat32(i * 4, true)), true);
            else d.setFloat32(i * 4, sd.getInt32(i * 4, true), true);
          }
          break;
        }
        case 0x6E: {                                     // MOVD/MOVQ load (r/m -> xmm)
          const len = (this.rex.w || P === 0xf3) ? 8 : 4;
          const m = this.modrm();
          const v = m.rmIsReg ? this.getRegIdx(m.rm, len === 8 ? 3 : 2) : this.rd(m.addr, len === 8 ? 3 : 2);
          const d = this.xmm[m.reg].u8;
          d.fill(0);
          for (let k = 0; k < len; k++) d[k] = Number((v >> BigInt(k * 8)) & 0xffn);
          break;
        }
        case 0x6F: {                                     // MOVDQA / MOVDQU / MOVQ load
          const len = P === 0xf2 ? 8 : 16;
          const m = this.modrm(), s = this.srcX(m, len);
          if (len === 16) this.xmm[m.reg].u8.set(s);
          else { this.xmm[m.reg].u8.fill(0); this.cpLo(m.reg, s, 8); }
          break;
        }
        case 0x70: {                                     // PSHUFD / PSHUFLW / PSHUFHW
          const m = this.modrm(1), imm = this.f8(), s = this.srcX(m, 16);
          const d = this.xmm[m.reg].dv;
          const sd = s._dv;
          if (P === 0x66 || P === 0xf2) {                 // PSHUFD / PSHUFLW: низкие 4 doubleword
            for (let i = 0; i < 4; i++)
              d.setUint32(i * 4, sd.getUint32(((imm >> (i * 2)) & 3) * 4, true), true);
          } else if (P === 0xf3) {                        // PSHUFHW: верхние 4 doubleword
            for (let i = 0; i < 4; i++)
              d.setUint32(8 + i * 4, sd.getUint32(8 + (((imm >> (i * 2)) & 3) * 4), true), true);
          } else this.unsup('0F 70 (PSHUFW — MMX)');
          break;
        }
        case 0x71: case 0x72: case 0x73:                  // группы сдвигов с imm8
          return this.sseShiftGroup(b);
        case 0x74: case 0x75: case 0x76: {                // PCMPEQB/W/D
          const kind = b === 0x74 ? 'u8' : b === 0x75 ? 'u16' : 'u32';
          const m = this.modrm(), s = this.srcX(m, 16);
          this.laneBin(m.reg, s, kind, 16 / LANE[kind][0], (x, y) => (x === y ? LANE[kind][3] : 0));
          break;
        }
        case 0x77: break;                                 // EMMS — nop (MMX-состояния нет)
        case 0x7E: {                                      // MOVD/MOVQ store (xmm -> r/m)
          const len = (this.rex.w || P === 0xf2 || P === 0xf3) ? 8 : 4;
          const m = this.modrm();
          const v = this.xmm[m.reg].bu64[0] & (len === 8 ? MASK[3] : MASK[2]);
          if (m.rmIsReg) this.setRegIdx(m.rm, len === 8 ? 3 : 2, v); else this.wr(m.addr, len === 8 ? 3 : 2, v);
          break;
        }
        case 0x7F: {                                      // MOVDQA/MOVDQU/MOVQ store
          const len = P === 0xf2 ? 8 : 16;               // F3 = MOVDQU (16), F2 = MOVQ (8); MOVNTDQ = 66 0F E7
          const m = this.modrm();
          if (m.rmIsReg) {
            const dst = this.xmm[m.rm].u8;
            if (len === 8) { dst.fill(0); dst.set(this.xmm[m.reg].u8.subarray(0, 8), 0); }
            else dst.set(this.xmm[m.reg].u8);
          } else this.stX(m.reg, m.addr, len);
          break;
        }
        case 0xC2: {                                      // CMPPS/CMPPD/CMPSS/CMPSD
          const imm = this.f8();
          const scalar = P === 0xf3 || P === 0xf2;
          const kind = (P === 0x66 || P === 0xf2) ? 'f64' : 'f32';
          const m = this.modrm(), s = this.srcX(m, 16);
          const sd = s._dv;
          const td = this._snapDV;
          this._snap16.set(this.xmm[m.reg].u8);
          const d = this.xmm[m.reg].dv;
          const cnt = scalar ? 1 : (kind === 'f64' ? 2 : 4);
          const sz = LANE[kind][0];
          const all = kind === 'f64' ? 0xffffffffffffffffn : 0xffffffffn;
          for (let i = 0; i < cnt; i++) {
            const ok = Cpu.cmpPred(imm, LANE[kind][1](d, i * sz), LANE[kind][1](sd, i * sz));
            const maskv = ok ? all : 0n;
            if (kind === 'f64') d.setBigUint64(i * sz, maskv, true); else d.setUint32(i * sz, Number(maskv), true);
            if (scalar) for (let k = 8; k < 16; k++) d.setUint8(k, td.getUint8(k));
          }
          break;
        }
        case 0xC3: {                                      // MOVNTI (F3)
          const m = this.modrm();
          const i = this.rex.w ? 3 : 2;
          if (m.rmIsReg) { this.unsup('0F C3 reg'); break; }
          this.wr(m.addr, i, this.getRegIdx(m.reg, i));
          break;
        }
        case 0xC6: {                                      // SHUFPS/SHUFPD/MOVNTSS/MOVNTSD
          const imm = this.f8();
          const m = this.modrm();
          if (P === 0xf3 || P === 0xf2) {                 // MOVNTSD/NTSS — запись lane0
            if (m.rmIsReg) { this.unsup('0F C6 reg'); break; }
            this.stX(m.reg, m.addr, P === 0xf3 ? 4 : 8); break;
          }
          const s = this.srcX(m, 16);
          const t = this._snap16;
          t.set(this.xmm[m.reg].u8);
          const sz = P === 0x66 ? 8 : 4;
          const d = this.xmm[m.reg].dv;
          if (P === 0x66) {                                // SHUFPD: 2 лан
            for (let i = 0; i < 2; i++) {
              const sel = (imm >> i) & 1;
              for (let k = 0; k < sz; k++) d.setUint8(i * sz + k, s[sel * 8 + k]);
            }
          } else {                                         // SHUFPS: 4 лан, 2 из dst, 2 из src
            for (let i = 0; i < 4; i++) {
              const sel = (imm >> (i * 2)) & 3;
              const from = i < 2 ? t : s;
              for (let k = 0; k < sz; k++) d.setUint8(i * sz + k, from[sel * sz + k]);
            }
          }
          break;
        }
        case 0xE6: {                                      // CVTDQ2PD (F3) / CVTTPS2DQ (F3+66) / CVTPS2DQ (66)
          const m = this.modrm(), d = this.xmm[m.reg].dv;
          if (P === 0xf3) {
            const s = this.srcX(m, 8); const sd = s._dv;
            for (let i = 0; i < 2; i++) d.setFloat64(i * 8, sd.getInt32(i * 4, true), true);
          } else if (P === 0x66) {
            const s = this.srcX(m, 16); const sd = s._dv;
            const tr = this.rep === 1;                   // F3 66 = усечение, 66 = округление
            for (let i = 0; i < 4; i++) {
              const f = sd.getFloat32(i * 4, true);
              d.setInt32(i * 4, tr ? Math.trunc(f) : Math.round(f), true);
            }
          } else this.unsup('0F E6');
          break;
        }
        default: return this.sse2(b, P);
      }
      return null;
    }
    /* Копирование len байт из srcBytes в XMM по смещению off. */
    cpLo2(dst, srcBytes, len, off) {
      const d = this.xmm[dst].u8;
      for (let i = 0; i < len; i++) d[off + i] = srcBytes[i];
    }
    /* Скалярная/упакованная плавающая арифметика (0F 51/58/59/5C/5D/5E/5F). */
    fpArith(b, P) {
      const kind = (P === 0x66 || P === 0xf2) ? 'f64' : 'f32';
      const scalar = (P === 0xf3 || P === 0xf2);
      const cnt = scalar ? 1 : (kind === 'f64' ? 2 : 4);
      const m = this.modrm();
      const s = this.srcX(m, cnt * LANE[kind][0] >= 16 ? 16 : LANE[kind][0] * cnt);
      this.laneBin(m.reg, s, kind, cnt, (x, y) => {
        switch (b) {
          case 0x51: return Math.sqrt(y);
          case 0x58: return x + y;
          case 0x59: return x * y;
          case 0x5C: return x - y;
          case 0x5D: return Math.min(x, y);
          case 0x5E: return x / y;
          default: return Math.max(x, y);
        }
      });
    }
    /* Сдвиг lane'ов DataView на cnt бит (arith — арифметический). */
    psShiftImm(d, laneSz, cnt, arith) {
      if (cnt <= 0) return;
      const idx = Math.log2(laneSz);            // 1->0, 2->1, 4->2, 8->3
      const bits = laneSz * 8;
      for (let i = 0; i < 16 / laneSz; i++) {
        const o = i * laneSz;
        let v, r;
        if (laneSz === 8) v = d.getBigUint64(o, true);
        else if (laneSz === 4) v = u(d.getUint32(o, true));
        else if (laneSz === 2) v = u(d.getUint16(o, true));
        else v = u(d.getUint8(o));
        if (cnt >= bits) {
          r = (arith && ((v >> u(bits - 1)) & 1n)) ? MASK[idx] : 0n;
        } else if (arith) {
          r = trunc(signed(v, idx) >> u(cnt), idx);
        } else r = (v >> u(cnt)) & MASK[idx];
        if (laneSz === 8) d.setBigUint64(o, r, true);
        else if (laneSz === 4) d.setUint32(o, Number(r & 0xffffffffn), true);
        else if (laneSz === 2) d.setUint16(o, Number(r & 0xffffn), true);
        else d.setUint8(o, Number(r & 0xffn));
      }
    }
    /* Сдвиг всего 128-битного регистра на cnt байт (PSLLDQ/PSRLDQ). */
    psShiftDQ(n, cnt, left) {
      const cur = this.xmm[n].u8, t = this._tmp16;
      t.fill(0);
      if (cnt < 16) {
        if (left) for (let i = 15; i >= cnt; i--) t[i] = cur[i - cnt];
        else for (let i = 0; i + cnt < 16; i++) t[i] = cur[i + cnt];
      }
      cur.set(t);
    }
    /* 0F 71/72/73 — группы сдвигов с imm8 (dest = modrm.rm). */
    sseShiftGroup(b) {
      const P = this.opSize ? 0x66 : (this.rep === 1 ? 0xf3 : this.rep === 2 ? 0xf2 : 0);
      const m = this.modrm(1), imm = this.f8();
      if (P !== 0x66) { this.unsup((P ? h2(P) + ' ' : '') + '0F ' + h2(b) + ' (MMX shift)'); return; }
      if (!m.rmIsReg) { this.unsup('0F ' + h2(b) + ' memory'); return; }
      const d = this.xmm[m.rm].dv, sub = m.reg;
      if (b === 0x71) {
        if (sub === 2) this.psShiftImm(d, 2, imm, false);       // PSRLW
        else if (sub === 4) this.psShiftImm(d, 2, imm, true);   // PSRAW
        else if (sub === 6) this.psShiftImm(d, 2, imm, false);  // PSLLW
        else this.unsup('0F 71 /' + sub);
      } else if (b === 0x72) {
        if (sub === 2) this.psShiftImm(d, 4, imm, false);       // PSRLD
        else if (sub === 4) this.psShiftImm(d, 4, imm, true);   // PSRAD
        else if (sub === 6) this.psShiftImm(d, 4, imm, false);  // PSLD
        else this.unsup('0F 72 /' + sub);
      } else {                                                  // 0x73
        if (sub === 2) this.psShiftImm(d, 8, imm, false);       // PSRLQ
        else if (sub === 3) this.psShiftDQ(m.rm, imm, false);   // PSRLDQ
        else if (sub === 6) this.psShiftImm(d, 8, imm, false);  // PSLLQ
        else if (sub === 7) this.psShiftDQ(m.rm, imm, true);    // PSLLDQ
        else this.unsup('0F 73 /' + sub);
      }
    }
    /* Сдвиги с количеством из xmm (PSRLW/D/Q, PSRAW/D, PSLLW/D/Q). */
    xmmShift(m, P, laneSz, arith) {
      const s = this.srcX(m, 8);
      const cb = s._dv.getBigUint64(0, true);
      const cnt = cb > u(laneSz * 8) ? laneSz * 8 : Number(cb);
      if (m.rmIsReg) { this.psShiftImm(this.xmm[m.reg].dv, laneSz, cnt, arith); return; }
      const addr = m.addr;
      const buf = this._tmp16, dv = this._tmpDV;
      this.mem.readInto(addr, 16, buf, 0);
      this.psShiftImm(dv, laneSz, cnt, arith);
      this.mem.writeBytes(addr, buf);
    }
    /* Упаковка со насыщением: нижние half lanes из dst, верхние — из src. */
    pack(dstN, srcBytes, srcKind, dstKind, unsignedDst) {
      const sd = srcBytes._dv;
      const dd = this.xmm[dstN].dv;
      const n = 16 / LANE[dstKind][0], half = n / 2;
      const a = [];
      for (let i = 0; i < half; i++) a.push(LANE[srcKind][1](dd, i * LANE[srcKind][0]));
      const sz = LANE[dstKind][0] * 8;
      const lo = unsignedDst ? 0 : -(2 ** (sz - 1)), hi = (2 ** (unsignedDst ? sz : sz - 1)) - 1;
      for (let i = 0; i < half; i++) {
        let v = a[i];
        v = v < lo ? lo : (v > hi ? hi : v);
        LANE[dstKind][2](dd, i * LANE[dstKind][0], v);
        let w = LANE[srcKind][1](sd, i * LANE[srcKind][0]);
        w = w < lo ? lo : (w > hi ? hi : w);
        LANE[dstKind][2](dd, (half + i) * LANE[dstKind][0], w);
      }
    }
    /* Интерлейсинг PUNPCKL / PUNPCKH: laneSz байт, hi — брать верх dst. */
    unpck(dvDst, srcBytes, laneSz, hi) {
      const n = 16 / laneSz, half = n / 2;
      const b0 = this._snap16;
      for (let k = 0; k < 16; k++) b0[k] = dvDst.getUint8(k);
      const res = this._tmp16;
      for (let i = 0; i < half; i++) {
        const dSrc = (hi ? half : 0) + i;
        for (let k = 0; k < laneSz; k++) {
          res[(2 * i) * laneSz + k] = b0[dSrc * laneSz + k];
          res[(2 * i + 1) * laneSz + k] = srcBytes[i * laneSz + k];
        }
      }
      for (let k = 0; k < 16; k++) dvDst.setUint8(k, res[k]);
    }
    /* 0F-опкоды, обработанные здесь: целочисленные packed (MMX/SSE2). */
    sse2(b, P) {
      const X = () => this.modrm();
      const need66 = (nm) => {
        if (P !== 0x66) { this.unsup((P ? h2(P) + ' ' : '') + '0F ' + h2(b) + ' (' + nm + ' — MMX)'); return null; }
        const m = X();
        return m;
      };
      switch (b) {
        case 0x60: case 0x61: case 0x62: case 0x6C:      // PUNPCKLBW/LWD/LDQ/LDQD
        case 0x68: case 0x69: case 0x6A: case 0x6D: {    // PUNPCKHBW/HWD/HDQ/HQDQ
          const m = need66('PUNPCK'); if (!m) break;
          const laneSz = (b === 0x60 || b === 0x68) ? 1 : (b === 0x61 || b === 0x69) ? 2 : (b === 0x62 || b === 0x6A) ? 4 : 8;
          const s = this.srcX(m, laneSz === 8 ? 16 : 8);
          this.unpck(this.xmm[m.reg].dv, s, laneSz, b >= 0x68);
          break;
        }
        case 0x63:                                       // PACKSSWB
          { const m = X(); this.pack(m.reg, this.srcX(m, 8), 'i16', 'i8', false); } break;
        case 0x64: case 0x65: case 0x66: {               // PCMPGTB/W/D (66 0F 66 = PANDN)
          if (b === 0x66 && P === 0x66) {
            const m = X(), s = this.srcX(m, 16);
            const idv = this._snapDV;
            this._snap16.set(this.xmm[m.reg].u8);
            const sd = s._dv;
            const d = this.xmm[m.reg].dv;
            for (let q = 0; q < 2; q++)
              d.setBigUint64(q * 8, ((~idv.getBigUint64(q * 8, true)) & MASK[3]) & sd.getBigUint64(q * 8, true), true);
            break;
          }
          if (P !== 0) { this.unsup('0F ' + h2(b) + ' with prefix'); break; }
          const kind = b === 0x64 ? 'i8' : b === 0x65 ? 'i16' : 'i32';
          const m = X(), s = this.srcX(m, 16);
          this.laneBin(m.reg, s, kind, 16 / LANE[kind][0], (x, y) => (x > y ? LANE[kind][3] : 0));
          break;
        }
        case 0x67:                                       // PACKUSWB
          { const m = X(); this.pack(m.reg, this.srcX(m, 8), 'i16', 'u8', true); } break;
        case 0x6B:                                       // PACKSSDW
          { const m = X(); this.pack(m.reg, this.srcX(m, 8), 'i32', 'i16', false); } break;
        case 0xC4: {                                     // PINSRW r/m16, imm8
          const m = this.modrm(1), imm = this.f8();
          const v = m.rmIsReg ? this.getRegIdx(m.rm, 1) : u(this.mem.readU16(m.addr));
          const lane = imm & 3;
          this.xmm[m.reg].dv.setUint16(lane * 2, Number(v & 0xffffn), true);
          break;
        }
        case 0xC5: {                                     // PEXTRW xmm, imm8 -> r32
          if (P === 0xf3) { this.unsup('F3 0F C5 (MOVDQ2Q)'); break; }
          const m = this.modrm(1), imm = this.f8();
          if (!m.rmIsReg) { this.unsup('0F C5 memory'); break; }
          this.setG32(m.rm, u(this.xmm[m.reg].dv.getUint16((imm & 3) * 2, true)));
          break;
        }
        case 0xD1: case 0xD2: case 0xD3:                  // PSRLW / PSRLD / PSRLQ
          this.xmmShift(X(), P, b === 0xD1 ? 2 : b === 0xD2 ? 4 : 8, false); break;
        case 0xE1: case 0xE2:                             // PSRAW / PSRAD
          { const m = X(); this.xmmShift(m, P, b === 0xE1 ? 2 : 4, true); } break;
        case 0xF1: case 0xF2: case 0xF3: {                // PSLLW / PSLLD / PSLLQ
          if (b === 0xF3 && P === 0xf2) {                 // F2 0F F0/F2?? — LDDQU это F2 0F F0
            this.unsup('0F F3 F2'); break;
          }
          const m = X();
          this.xmmShift(m, P, b === 0xF1 ? 2 : b === 0xF2 ? 4 : 8, false);
          break;
        }
        case 0xF0: {                                     // F2 0F F0 = LDDQU
          const m = X();
          if (P !== 0xf2) { this.unsup('0F F0'); break; }
          const s = this.srcX(m, 16);
          this.xmm[m.reg].u8.set(s);
          break;
        }
        case 0xD4: {                                     // PADDQ
          const m = need66('PADDQ'); if (!m) break;
          const s = this.srcX(m, 16), sd = s._dv;
          const d = this.xmm[m.reg].dv;
          for (let q = 0; q < 2; q++) d.setBigUint64(q * 8, d.getBigUint64(q * 8, true) + sd.getBigUint64(q * 8, true), true);
          break;
        }
        case 0xFB: {                                     // PSUBQ
          const m = need66('PSUBQ'); if (!m) break;
          const s = this.srcX(m, 16), sd = s._dv;
          const d = this.xmm[m.reg].dv;
          for (let q = 0; q < 2; q++) d.setBigUint64(q * 8, d.getBigUint64(q * 8, true) - sd.getBigUint64(q * 8, true), true);
          break;
        }
        case 0xD5:                                       // PMULLW
          { const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, 'i16', 8, (x, y) => (x * y) | 0); } break;
        case 0xE4:                                       // PMULHUW
          { const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, 'u16', 8, (x, y) => Math.floor((x * y) / 65536)); } break;
        case 0xE5:                                       // PMULHW
          { const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, 'i16', 8, (x, y) => Math.floor((x * y) / 65536)); } break;
        case 0xE7:                                       // MOVNTDQ m128, xmm (66) — обычная запись
          { const m = need66('MOVNTDQ'); if (!m) break;
            if (m.rmIsReg) this.xmm[m.rm].u8.set(this.xmm[m.reg].u8);
            else this.stX(m.reg, m.addr, 16); } break;
        case 0xF4: {                                     // PMULUDQ
          const m = need66('PMULUDQ'); if (!m) break;
          const s = this.srcX(m, 16), sd = s._dv;
          const d = this.xmm[m.reg].dv;
          for (let q = 0; q < 2; q++) {
            const a = u(d.getUint32(q * 8, true)), bb = u(sd.getUint32(q * 8, true));
            d.setBigUint64(q * 8, a * bb, true);
          }
          break;
        }
        case 0xF5: {                                     // PMADDWD
          const m = need66('PMADDWD'); if (!m) break;
          const s = this.srcX(m, 16), sd = s._dv;
          const dd = this._snapDV;
          this._snap16.set(this.xmm[m.reg].u8);
          const d = this.xmm[m.reg].dv;
          for (let q = 0; q < 4; q++) {
            const v = dd.getInt16(q * 8, true) * sd.getInt16(q * 8, true) +
                      dd.getInt16(q * 8 + 2, true) * sd.getInt16(q * 8 + 2, true);
            d.setInt32(q * 4, v, true);
          }
          break;
        }
        case 0xF6: {                                     // PSADBW
          const m = need66('PSADBW'); if (!m) break;
          const s = this.srcX(m, 16);
          const cur = this._snap16;
          cur.set(this.xmm[m.reg].u8);
          const d = this.xmm[m.reg].dv;
          let lo = 0, hi = 0;
          for (let i = 0; i < 8; i++) lo += Math.abs(cur[i] - s[i]);
          for (let i = 8; i < 16; i++) hi += Math.abs(cur[i] - s[i]);
          d.setBigUint64(0, u(lo), true); d.setBigUint64(8, u(hi), true);
          break;
        }
        case 0xF7: {                                     // MASKMOVDQU (66) — запись по маске в [RDI]
          if (P !== 0x66) { this.unsup('0F ' + h2(b) + ' (MASKMOVQ — MMX)'); break; }
          const m = X();
          if (!m.rmIsReg) { this.unsup('MASKMOVDQU memory'); break; }
          const data = this.xmm[m.reg].u8, mask = this.xmm[m.rm].u8;
          const di = Number(this.g(7) & MASK[3]);
          const out = [];
          for (let i = 0; i < 16; i++) if (mask[i] & 0x80) out.push([di + i, data[i]]);
          for (const [a, v] of out) this.mem.writeU8(a, v);
          break;
        }
        case 0xD7: {                                     // PMOVMSKB -> r32
          if (P !== 0x66) { this.unsup('0F D7 (MOVMSK — MMX)'); break; }
          const m = X();
          if (!m.rmIsReg) { this.unsup('0F D7 memory'); break; }
          let mk = 0;
          const u8 = this.xmm[m.rm].u8;
          for (let i = 0; i < 16; i++) if (u8[i] & 0x80) mk |= (1 << i);
          this.setG32(m.reg, u(mk));
          break;
        }
        case 0xD6: {                                     // MOVQ store (F3)
          const m = X();
          if (m.rmIsReg) { this.unsup('0F D6 reg'); break; }
          this.stX(m.reg, m.addr, 8);
          break;
        }
        case 0xE0: case 0xE3:                             // PAVGB / PMULHUW(уже) — здесь PAVGB
          { const kind = 'u8';
            const m = X(), s = this.srcX(m, 16);
            if (b === 0xE3) { this.laneBin(m.reg, s, 'u16', 8, (x, y) => Math.floor((x * y) / 65536)); }
            else this.laneBin(m.reg, s, kind, 16, (x, y) => Math.floor((x + y + 1) / 2)); } break;
        case 0xD8:                                       // PSUBUSB
          { const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, 'u8', 16, (x, y) => Math.max(0, x - y)); } break;
        case 0xD9:                                       // PSUBUSW
          { const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, 'u16', 8, (x, y) => Math.max(0, x - y)); } break;
        case 0xDA:                                       // PMINUB
          { const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, 'u8', 16, (x, y) => Math.min(x, y)); } break;
        case 0xDC:                                       // PADDUSB
          { const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, 'u8', 16, (x, y) => Math.min(255, x + y)); } break;
        case 0xDD:                                       // PADDUSW
          { const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, 'u16', 8, (x, y) => Math.min(65535, x + y)); } break;
        case 0xDE:                                       // PMAXUB
          { const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, 'u8', 16, (x, y) => Math.max(x, y)); } break;
        case 0xDB: {                                     // PAND (ANDPD-эквивалент, побитово 128 бит)
          const m = X(), s = this.srcX(m, 16);
          const d = this.xmm[m.reg].dv;
          this._snap16.set(this.xmm[m.reg].u8);
          const sd = s._dv, idv = this._snapDV;
          for (let q = 0; q < 2; q++)
            d.setBigUint64(q * 8, idv.getBigUint64(q * 8, true) & sd.getBigUint64(q * 8, true), true);
        } break;
        case 0xDF: {                                     // PANDN: dst = ~dst & src
          const m = X(), s = this.srcX(m, 16);
          const d = this.xmm[m.reg].dv;
          this._snap16.set(this.xmm[m.reg].u8);
          const sd = s._dv, idv = this._snapDV;
          for (let q = 0; q < 2; q++)
            d.setBigUint64(q * 8, ((~idv.getBigUint64(q * 8, true)) & MASK[3]) & sd.getBigUint64(q * 8, true), true);
        } break;
        case 0xE8: case 0xE9: {                           // PSUBSB / PSUBSW
          const kind = b === 0xE8 ? 'i8' : 'i16';
          const m = X(), s = this.srcX(m, 16);
          const lim = kind === 'i8' ? 127 : 32767;
          this.laneBin(m.reg, s, kind, 16 / LANE[kind][0],
            (x, y) => Math.max(-lim - 1, Math.min(lim, x - y)));
          break;
        }
        case 0xEA: case 0xEE: {                           // PMINSW / PMAXSW
          const m = X(), s = this.srcX(m, 16);
          this.laneBin(m.reg, s, 'i16', 8, b === 0xEA ? (x, y) => Math.min(x, y) : (x, y) => Math.max(x, y));
          break;
        }
        case 0xEC: case 0xED: {                           // PADDSB / PADDSW
          const kind = b === 0xEC ? 'i8' : 'i16';
          const m = X(), s = this.srcX(m, 16);
          const lim = kind === 'i8' ? 127 : 32767;
          this.laneBin(m.reg, s, kind, 16 / LANE[kind][0],
            (x, y) => Math.max(-lim - 1, Math.min(lim, x + y)));
          break;
        }
        case 0xF8: case 0xF9: case 0xFA:                  // PSUBB / PSUBW / PSUBD
          { const kind = b === 0xF8 ? 'u8' : b === 0xF9 ? 'u16' : 'u32';
            const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, kind, 16 / LANE[kind][0], (x, y) => x - y); } break;
        case 0xFC: case 0xFD: case 0xFE:                  // PADDB / PADDW / PADDD
          { const kind = b === 0xFC ? 'u8' : b === 0xFD ? 'u16' : 'u32';
            const m = X(), s = this.srcX(m, 16);
            this.laneBin(m.reg, s, kind, 16 / LANE[kind][0], (x, y) => x + y); } break;
        default:
          this.unsup('0F ' + h2(b) + (P ? ' (prefix ' + h2(P) + ')' : ''));
      }
      return null;
    }
    /* ------------------- Эскейп 0F 38: SSSE3 / SSE4.1 / MOVBE / CRC32 ------- */
    /* Горизонтальные PHADD/PHSUB: out[i] = in[2i]+in[2i+1], низ — из dst, верх — из src. */
    hadd(dst, srcBytes, kind, count, sat) {
      const sz = LANE[kind][0], g = LANE[kind][1], s = LANE[kind][2];
      const d = this.xmm[dst].dv, sd = srcBytes._dv;
      const half = count / 2, out = new Array(count);
      const lim = sz === 2 ? 0x7fff : 0x7fffffff;
      for (let i = 0; i < half; i++) {
        let v = g(d, 2 * i * sz) + g(d, (2 * i + 1) * sz);
        if (sat) v = Math.max(-lim - 1, Math.min(lim, v));
        out[i] = v;
      }
      for (let i = 0; i < half; i++) {
        let v = g(sd, 2 * i * sz) + g(sd, (2 * i + 1) * sz);
        if (sat) v = Math.max(-lim - 1, Math.min(lim, v));
        out[half + i] = v;
      }
      for (let i = 0; i < count; i++) s(d, i * sz, out[i]);
    }
    hsub(dst, srcBytes, kind, count, sat) {
      const sz = LANE[kind][0], g = LANE[kind][1], s = LANE[kind][2];
      const d = this.xmm[dst].dv, sd = srcBytes._dv;
      const half = count / 2, out = new Array(count);
      const lim = sz === 2 ? 0x7fff : 0x7fffffff;
      for (let i = 0; i < half; i++) {
        let v = g(d, 2 * i * sz) - g(d, (2 * i + 1) * sz);
        if (sat) v = Math.max(-lim - 1, Math.min(lim, v));
        out[i] = v;
      }
      for (let i = 0; i < half; i++) {
        let v = g(sd, 2 * i * sz) - g(sd, (2 * i + 1) * sz);
        if (sat) v = Math.max(-lim - 1, Math.min(lim, v));
        out[half + i] = v;
      }
      for (let i = 0; i < count; i++) s(d, i * sz, out[i]);
    }
    sse38() {
      const P = this.opSize ? 0x66 : (this.rep === 1 ? 0xf3 : this.rep === 2 ? 0xf2 : 0);
      const b = this.f8();
      const X = () => this.modrm();
      const need66 = () => { if (P !== 0x66) { this.unsup('0F 38 ' + h2(b) + ' (66 required)'); return false; } return true; };
      switch (b) {
        case 0x00: {                                        // PSHUFB: перестановка байт по управлению rm
          if (!need66()) break;
          const m = X(), c = this.srcX(m, 16), d = this.xmm[m.reg].u8;
          const src = this._snap16;
          src.set(d);
          const out = this._tmp16;
          for (let i = 0; i < 16; i++) out[i] = (c[i] & 0x80) ? 0 : src[c[i] & 15];
          d.set(out); break;
        }
        case 0x01: case 0x02: case 0x03:                    // PHADDW / PHADDD / PHADDSW
        case 0x05: case 0x06: case 0x07: {                  // PHSUBW / PHSUBD / PHSUBSW
          if (!need66()) break;
          const kind = (b === 0x02 || b === 0x06) ? 'i32' : 'i16';
          const m = X(), s = this.srcX(m, 16);
          const sat = b === 0x03 || b === 0x07;
          if (b <= 0x03) this.hadd(m.reg, s, kind, kind === 'i16' ? 8 : 4, sat);
          else this.hsub(m.reg, s, kind, kind === 'i16' ? 8 : 4, sat);
          break;
        }
        case 0x04: {                                        // PMADDUBSW: u8 * i8 с насыщением пары
          if (!need66()) break;
          const m = X(), s = this.srcX(m, 16);
          const a = this._snap16;
          a.set(this.xmm[m.reg].u8);
          const sd = s._dv, d = this.xmm[m.reg].dv;
          for (let i = 0; i < 8; i++) {
            const v = a[2 * i] * sd.getInt8(2 * i) + a[2 * i + 1] * sd.getInt8(2 * i + 1);
            d.setInt16(i * 2, Math.max(-0x8000, Math.min(0x7fff, v)), true);
          }
          break;
        }
        case 0x08: case 0x09: case 0x0a: {                  // PSIGNB / PSIGNW / PSIGND
          if (!need66()) break;
          const kind = b === 0x08 ? 'i8' : b === 0x09 ? 'i16' : 'i32';
          const m = X(), s = this.srcX(m, 16);
          this.laneBin(m.reg, s, kind, 16 / LANE[kind][0], (x, y) => (y === 0 ? 0 : (y < 0 ? -x : x)));
          break;
        }
        case 0x0b: {                                        // PMULHRSW
          if (!need66()) break;
          const m = X(), s = this.srcX(m, 16);
          this.laneBin(m.reg, s, 'i16', 8, (x, y) => ((x * y + 0x4000) >> 15));
          break;
        }
        case 0x17: {                                        // PTEST: CF/ZF от масок src2 & ~src1 / src2 & src1
          if (!need66()) break;
          const m = X(), s = this.srcX(m, 16), a = this.xmm[m.reg].u8;
          let and = 0, andnot = 0;
          for (let i = 0; i < 16; i++) { and |= a[i] & s[i]; andnot |= (~a[i] & s[i]) & 0xff; }
          this.flags.zf = and === 0 ? 1 : 0; this.flags.cf = andnot === 0 ? 1 : 0;
          this.flags.of = 0; this.flags.sf = 0; this.flags.af = 0; this.flags.pf = 0;
          break;
        }
        case 0x18: {                                        // PBLENDVB: побайтовый выбор по старшему биту байта xmm0
          if (!need66()) break;
          const m = X(), s = this.srcX(m, 16), d = this.xmm[m.reg].u8, z = this.xmm[0].u8;
          for (let i = 0; i < 16; i++) if (z[i] & 0x80) d[i] = s[i];
          break;
        }
        case 0x1c: case 0x1d: case 0x1e: {                  // PABSB / PABSW / PABSD
          if (!need66()) break;
          const kind = b === 0x1c ? 'i8' : b === 0x1d ? 'i16' : 'i32';
          const m = X(), s = this.srcX(m, 16);
          this.laneBin(m.reg, s, kind, 16 / LANE[kind][0], (x) => Math.abs(x));
          break;
        }
        case 0x20: case 0x21: case 0x22:                    // PMOVSXBW/BD/BQ/WD/WQ/DQ (20-25)
        case 0x23: case 0x24: case 0x25:
        case 0x30: case 0x31: case 0x32:                    // PMOVZXBW/BD/BQ/WD/WQ/DQ (30-35)
        case 0x33: case 0x34: case 0x35: {
          if (!need66()) break;
          const t = b & 7;
          const srcKind = ['u8', 'u8', 'u8', 'u16', 'u16', 'u32'][t];
          const dstKind = ['i16', 'i32', 'i64', 'i32', 'i64', 'i64'][t];
          const cnt = [8, 4, 2, 4, 2, 2][t];
          const zeroX = b >= 0x30;
          const m = X(), s = this.srcX(m, 8);
          const sd = s._dv;
          const d = this.xmm[m.reg].dv;
          const sg = LANE[zeroX ? srcKind : 'i' + srcKind.slice(1)][1];
          const ss = LANE[dstKind][2], ssz = LANE[srcKind][0];
          for (let i = 0; i < cnt; i++) ss(d, i * LANE[dstKind][0], sg(sd, i * ssz));
          break;
        }
        case 0x28: {                                        // PMULDQ: знаковые qword-произведения
          if (!need66()) break;
          const m = X(), s = this.srcX(m, 16);
          const d = this.xmm[m.reg].dv, sd = s._dv;
          const a0 = d.getBigInt64(0, true), a1 = d.getBigInt64(8, true);
          const b0 = sd.getBigInt64(0, true), b1 = sd.getBigInt64(8, true);
          d.setBigInt64(0, a0 * b0, true); d.setBigInt64(8, a1 * b1, true);
          break;
        }
        case 0x29: {                                        // PCMPEQQ
          if (!need66()) break;
          const m = X(), s = this.srcX(m, 16);
          this.laneBin(m.reg, s, 'u64', 2, (x, y) => (x === y ? 0xffffffffffffffffn : 0n));
          break;
        }
        case 0x2a: {                                        // MOVNTDQA — когерентная загрузка как movdqa
          if (!need66()) break;
          const m = X(); this.xmm[m.reg].u8.set(this.srcX(m, 16));
          break;
        }
        case 0x2b: {                                        // PACKUSDW: i32 -> u16 с насыщением
          if (!need66()) break;
          const m = X(), s = this.srcX(m, 16);
          const d = this.xmm[m.reg].dv, sd = s._dv;
          const a = [d.getInt32(0, true), d.getInt32(4, true), d.getInt32(8, true), d.getInt32(12, true)];
          const bb = [sd.getInt32(0, true), sd.getInt32(4, true), sd.getInt32(8, true), sd.getInt32(12, true)];
          const sat = (v) => (v < 0 ? 0 : (v > 0xffff ? 0xffff : v));
          for (let i = 0; i < 4; i++) d.setUint16(i * 2, sat(a[i]), true);
          for (let i = 0; i < 4; i++) d.setUint16(8 + i * 2, sat(bb[i]), true);
          break;
        }
        case 0x40:                                          // PMULLD / PMULHD / PMULHUD / PMULHRW
        case 0x41: case 0x42: case 0x43: {
          if (!need66()) break;
          const m = X(), s = this.srcX(m, 16);
          let fn;
          if (b === 0x40) fn = (x, y) => Math.imul(x, y);
          else if (b === 0x41) fn = (x, y) => Number((BigInt(x) * BigInt(y)) >> 32n);
          else if (b === 0x42) fn = (x, y) => Number((BigInt.asUintN(32, BigInt(x)) * BigInt.asUintN(32, BigInt(y))) >> 32n);
          else fn = (x, y) => Number((BigInt(x) * BigInt(y) + 0x4000000n) >> 31n);
          this.laneBin(m.reg, s, 'i32', 4, fn);
          break;
        }
        case 0xf0: case 0xf1: {                             // MOVBE (без префикса) / CRC32 (F2)
          if (P === 0) {
            const m = X();
            if (m.rmIsReg) { this.unsup('MOVBE reg,reg'); break; }
            const len = b === 0xf0 ? 2 : (this.rex.w ? 8 : (this.opSize === 1 ? 2 : 4));
            const bs = this.mem.readBytes(m.addr, len);
            let v = 0n;
            for (let k = 0; k < len; k++) v = (v << 8n) | BigInt(bs[len - 1 - k]);
            this.setRegIdx(m.reg, len === 2 ? 1 : len === 4 ? 2 : 3, v);
            break;
          }
          if (P === 0xf2) {
            const m = X();
            const i = b === 0xf0 ? 0 : this.opI();
            const v = this.getOp(m, i);
            const T = crc32cTable();
            let c = (~Number(this.g(m.reg) & 0xffffffffn)) >>> 0;
            for (let k = 0; k < SZ[i]; k += 8) {
              const byte = Number((v >> BigInt(k)) & 0xffn);
              c = (T[(c ^ byte) & 0xff] ^ (c >>> 8)) >>> 0;
            }
            this.setG(m.reg, BigInt((~c) >>> 0));
            this.flags.of = 0; this.flags.sf = 0; this.flags.zf = 0;
            this.flags.af = 0; this.flags.pf = 0; this.flags.cf = 0;
            break;
          }
          this.unsup('0F 38 ' + h2(b) + ' (prefix ' + h2(P) + ')');
          break;
        }
        default:
          this.unsup('0F 38 ' + h2(b) + (P ? ' (prefix ' + h2(P) + ')' : ''));
      }
      return null;
    }
    /* ------------------- Эскейп 0F 3A: SSE4.1 (имм8 после modrm) ------------- */
    sse3a() {
      const P = this.opSize ? 0x66 : (this.rep === 1 ? 0xf3 : this.rep === 2 ? 0xf2 : 0);
      const b = this.f8();
      const X = () => this.modrm();
      const need66 = () => { if (P !== 0x66) { this.unsup('0F 3A ' + h2(b) + ' (66 required)'); return false; } return true; };
      switch (b) {
        case 0x08: case 0x09: case 0x0a: case 0x0b: {       // ROUNDPS / ROUNDPD / ROUNDSS / ROUNDSD
          if (!need66()) break;
          const m = X(), imm = this.f8();
          const kind = (b === 0x09 || b === 0x0b) ? 'f64' : 'f32';
          const cnt = b === 0x09 ? 2 : (b === 0x08 ? 4 : 1);
          const mode = (imm & 2) ? 0 : (imm & 3);           // bit2 = режим из MXCSR (near-even ~ near-away)
          this.laneUn(m.reg, kind, cnt, (x) => {
            if (!isFinite(x)) return x;
            if (mode === 1) return Math.floor(x);
            if (mode === 2) return Math.ceil(x);
            if (mode === 3) return Math.trunc(x);
            return x < 0 ? -Math.round(-x) : Math.round(x);  // nearest, ties away from zero
          });
          break;
        }
        case 0x0c: case 0x0d: {                             // BLENDPS / BLENDPD (imm8 — маска лан)
          if (!need66()) break;
          const m = X(), s = this.srcX(m, 16), imm = this.f8();
          const kind = b === 0x0c ? 'f32' : 'f64', cnt = b === 0x0c ? 4 : 2;
          const sz = LANE[kind][0], g = LANE[kind][1], st = LANE[kind][2];
          const d = this.xmm[m.reg].dv, sd = s._dv;
          for (let i = 0; i < cnt; i++) if ((imm >> i) & 1) st(d, i * sz, g(sd, i * sz));
          break;
        }
        case 0x0f: {                                        // PALIGNR: конкатенация dst:src >> imm8 байт
          if (!need66()) break;
          const m = X(), imm = this.f8();
          const s = this.srcX(m, 16), d = this.xmm[m.reg].u8;
          const a = this._snap16;
          a.set(d);
          const out = this._tmp16;
          if (imm < 16) { for (let i = 0; i < 16; i++) out[i] = i + imm < 16 ? a[i + imm] : s[i + imm - 16]; }
          else out.fill((s[15] & 0x80) ? 0xff : 0);
          d.set(out);
          break;
        }
        case 0x14: case 0x15: case 0x16: case 0x17: {       // PEXTRB / PEXTRW / PEXTRD-Q / EXTRACTPS
          if (!need66()) break;
          const m = X(), imm = this.f8();
          const kind = b === 0x14 ? 'u8' : b === 0x15 ? 'u16' : (b === 0x16 && this.rex.w) ? 'u64' : 'u32';
          const laneN = b === 0x14 ? imm & 15 : b === 0x15 ? imm & 7 : kind === 'u64' ? imm & 1 : imm & 3;
          const v = LANE[kind][1](this.xmm[m.reg].dv, laneN * LANE[kind][0]);
          if (m.rmIsReg) {
            if (b === 0x17 || this.rex.w) this.setG(m.rm, BigInt(v));
            else this.setRegIdx(m.rm, kind === 'u8' ? 0 : 1, u(v));
          } else {
            const a = m.addr;
            if (kind === 'u8') this.mem.writeU8(a, Number(v));
            else if (kind === 'u16') this.mem.writeU16(a, Number(v));
            else this.mem.writeU32(a, Number(v));
          }
          break;
        }
        case 0x20: {                                        // PINSRB
          if (!need66()) break;
          const m = X(), imm = this.f8(), d = this.xmm[m.reg].u8;
          d[imm & 15] = m.rmIsReg ? this.xmm[m.rm].u8[imm & 15] : this.mem.readU8(m.addr);
          break;
        }
        case 0x21: {                                        // INSERTPS
          if (!need66()) break;
          const m = X(), imm = this.f8(), d = this.xmm[m.reg].dv;
          const cur = [d.getUint32(0, true), d.getUint32(4, true), d.getUint32(8, true), d.getUint32(12, true)];
          for (let i = 0; i < 4; i++) if ((imm >> i) & 1) cur[i] = 0;
          const val = m.rmIsReg ? this.xmm[m.rm].dv.getUint32((imm & 3) * 4, true)
                                : this.mem.readU32(m.addr);
          cur[(imm >> 4) & 3] = val;
          for (let i = 0; i < 4; i++) d.setUint32(i * 4, cur[i], true);
          break;
        }
        case 0x22: {                                        // PINSRD / PINSRQ (REX.W)
          if (!need66()) break;
          const m = X(), imm = this.f8();
          const w64 = this.rex.w;
          const d = this.xmm[m.reg].dv;
          const v = m.rmIsReg ? (this.g(m.rm) & MASK[w64 ? 3 : 2])
                              : (w64 ? this.mem.readU64(m.addr) : BigInt(this.mem.readU32(m.addr)));
          if (w64) d.setBigUint64((imm & 1) * 8, v, true);
          else d.setUint32((imm & 3) * 4, Number(v), true);
          break;
        }
        default:
          this.unsup('0F 3A ' + h2(b) + (P ? ' (prefix ' + h2(P) + ')' : ''));
      }
      return null;
    }
    /* Цикл исполнения: maxInstr инструкций либо до halt/ошибки. */
    run(maxInstr = 1000000) {
      if (this.jit) return this.jit.run(maxInstr);
      const limit = maxInstr > 0 ? maxInstr : Infinity;
      let n = 0;
      try {
        while (n < limit) {
          const r = this.step();
          if (r) return { reason: String(r), rip: this.rip, count: n };
          n++;
          this.counter++;   // бортовое время: RDTSC / ACPI PM-таймер / APIC-таймер идут за инструкциями
        }
        return { reason: 'count', rip: this.rip, count: n };
      } catch (e) {
        e.instrCount = n; e.instrRip = this.rip;
        if (e instanceof CpuHalt) return { reason: e.reason, rip: this.rip, count: n, error: e };
        throw e;
      }
    }
    /* Запуск точки входа: задать RIP и выполнить до остановки. */
    start(rip, maxInstr) {
      this.setRip(rip);
      return this.run(maxInstr);
    }
  }

  const X86 = { Cpu, UnsupportedOpcode, CpuHalt, LANE };
  global.X86 = X86;
  if (typeof module !== 'undefined' && module.exports) module.exports = X86;
})(typeof window !== 'undefined' ? window : globalThis);

