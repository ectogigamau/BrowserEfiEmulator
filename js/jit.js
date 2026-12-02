/* js/jit.js — JIT-транслятор прямолинейных basic-блоков поверх интерпретатора x86.js.

   Модель: интерпретатор остаётся ИСТОЧНИКОМ СЕМАНТИКИ и запасным путём.
   Транслятор декодирует прямолинейный участок кода (block) и генерирует
   JS-функцию `fn(cpu, D) -> число|строка`:
     * число k — ретировано k инструкций, cpu.rip обновлён;
     * строка — причина остановки (hlt/syscall/…), ретировано jit._pk инструкций.
   Горячие целочисленные инструкции компилируются вызовами ТЕХ ЖЕ хелперов Cpu
   (aluN/aluP/regN/setRegN/opN/setOpN/loadP/storeP/pushP/popN/pushNum/cond/…),
   что использует интерпретатор: совпадение семантики по построению (широко
   используются compile-time константы: индексы регистров, ширины, imm, адрес
   RIP-относительных операндов). Байтовые доступы к AH/CH/DH инлайнятся по
   compile-time известному наличию REX (чтобы не зависеть от c.hasRex в рантайме).

   Всё остальное (SSE, x87, string ops, сдвиги, imul/div, cmpxchg, rdtsc,
   syscall, in/out, …) исполняется ГЕНЕРИК-РЕПЛЕЕМ: на cpu восстанавливается
   состояние префиксов, _fmax=0 (выборка идёт холодным путём прямо из памяти),
   вызывается c.execOp(op) — интерпретатор сам двигает rip. Генерик ВСЕГДА
   заканчивает блок (его длина не вычисляется таблицей).

   Блок обрывается на любой передаче управления (jmp/jcc/call/ret) — цикл
   крутится в Jit.run: Map-lookup цели + вызов функции блока. hostCalls/probes
   (динамически регистрируемые цели CALL/JMP) проверяются В СГЕНЕРИРОВАННОМ
   КОДЕ инструкций call/jmp: проверки встраиваются на компиляции, когда cpu._hcAny
   (ставится первой регистрацией hostCall()/probeCall(), которая сбрасывает кэш
   блоков Jit._flush — дальше мапы читаются в рантайме). Пока флагов нет — цена
   ноль; FV_RECOVERY (EmulatorPkg) с host-вызовами идёт JIT-путём наравне с
   OVMF. Адресные хуки (биты 1|2 _hookMode) и trace обходят JIT целиком;
   глобальный exec-хук (бит 4) переживается прологом блока (срабатывает на
   входе в блок — движковые хуки ловят мишени на началах блоков).
   Семантический эквивалент интерпретатору: hostCall/probes проверяются
   только на E8/E9/FF /2,/4,/5 (как в x86.js), НЕ на jcc/ret/fallthrough;
   позиция проверок (rip, порядок push, перезапись rip пробой) зеркалит их.

   Инвалидация: memory.js -> Cpu.onCodeInvalidate -> Jit.invalidatePage(num):
   блоки страниц сбрасываются вместе с IC-кэшем интерпретатора.

   Поддерживается (специализированно): ALU 00-3D (6 форм), grp1 80/81/83,
   test 84/85, mov 88-8B/B0-BF/C6/C7, lea, movsxd 63, push/pop reg, push imm,
   jcc 70-7F и 0F 80-8F, jmp/call rel, ret/c2, FF (inc/dec/call/jmp/push),
   cmovcc/setcc, movzx/movsx, cладкие nop (0F 08/09/1D/1E/1F), f5/f8-fd.
   Прочее — генерик-реплей. JIT отключается опцией new Cpu(mem, {jit:false}).
*/
(function (global) {
  'use strict';

  const PFX = new Uint8Array(256);
  for (let i = 0x40; i <= 0x4f; i++) PFX[i] = 1;
  PFX[0x66] = 2; PFX[0x67] = 3; PFX[0xf2] = 4; PFX[0xf3] = 5; PFX[0xf0] = 6;
  PFX[0x2e] = 7; PFX[0x36] = 7; PFX[0x3e] = 7; PFX[0x26] = 7; PFX[0x64] = 7; PFX[0x65] = 7;

  const TWO32 = 4294967296;
  const MASKN = [0xff, 0xffff, 0xffffffff];
  const HEAT_BITS = 14, HSZ = 1 << HEAT_BITS, HMASK = HSZ - 1;
  const HEAT_TH = 3;              // запусков блока на адрес -> компиляция
  /* 24000 блоков: рабочий набор FV_RECOVERY ~20к (OVMF — единицы тысяч);
   * при 9000 был шторм пересборки (flush -> перекомпиляция с нуля). */
  const MAX_BLOCKS = 24000;       // сброс всего при переполнении
  const MAX_NOJIT = 65536;
  const MAX_I = 32;               // инструкций в блоке

  const hsh = (a) => (Math.imul((a ^ (Math.floor(a / TWO32) | 0)) >>> 0, 2654435761) >>> 17) & HMASK;
  const BSZ = 1 << 15, BMASK = BSZ - 1;      // inline-кэш блоков (тег -> fn)
  const hshB = (a) => (Math.imul((a ^ (Math.floor(a / TWO32) | 0)) >>> 0, 2246822519) >>> 9) & BMASK;

  /* Инструкции, обращающиеся к памяти: перед ними выставляем c.rip на адрес
     ПОСЛЕ инструкции — как в интерпретаторе (байты к моменту доступа уже
     выбраны). Нужен точный RIP в дампе при гостевой аварии памяти. */
  const MEMRE = /c\.mem\.|loadP\(|storeP\(|pushP\(|popN\(|popPair\(|pushNum\(|readPair\(|writePair\(/;

  /* Условия (cc) как выражение над F (=cpu.flags) — точная копия тела Cpu.cond,
     чтобы сгенерированный код не делал вызов на каждый переход/CMOV/SETcc. */
  const COND = ['F.of===1', 'F.of===0', 'F.cf===1', 'F.cf===0', 'F.zf===1', 'F.zf===0',
                '(F.cf|F.zf)===1', '(F.cf|F.zf)===0', 'F.sf===1', 'F.sf===0',
                'F.pf===1', 'F.pf===0', '(F.sf^F.of)===1', '(F.sf^F.of)===0',
                '(F.zf===1||(F.sf^F.of)===1)', '(F.zf===0&&(F.sf^F.of)===0)'];

  class Jit {
    constructor(cpu) {
      this.cpu = cpu;
      this.blocks = new Map();          // rip(Number) -> fn(_n: инстр., _d: дескрипторы)
      this.noJit = new Set();           // адреса, не подлежащие компиляции (до инвалидации)
      this.pageBlk = new Map();         // pageNum -> Set<rip>
      this.heatTag = new Float64Array(HSZ); this.heatTag.fill(-1);
      this.heatCnt = new Uint8Array(HSZ);
      /* Inline-кэш блоков: direct-mapped таблица (тег -> fn) поверх Map, чтобы
       * горячий путь не зависел от хеш-таблицы с двойными ключами. */
      this.blkTag = new Float64Array(BSZ); this.blkTag.fill(-1);
      this.blkFn = new Array(BSZ).fill(null);
      /* Диагностика (включается из тестов): покрытие и теплые адреса. */
      this.stats = false;
      this.sBlk = 0; this.sBlkInstr = 0; this.sInterp = 0;
      this.blkHit = new Map(); this.stepHit = new Map();
      this._pk = 0;                     // ретировано в блоке перед остановкой-строкой
      this._skip = false;               // пролог-хук «обработал» инструкцию (блок вернул 0)
      this._curA = -1;                  // адрес выполняемого блока (для диагностики аварий)
      this.dead = false;                // внутренняя авария -> чистый интерпретатор
      this.compiled = 0;
    }

    /* Цикл исполнения — замена Cpu.run(). Семантика возврата идентична. */
    run(maxInstr) {
      const c = this.cpu;
      let n = 0;
      this._curA = -1;
      const limit = maxInstr > 0 ? maxInstr : Infinity;
      /* Обход JIT: адресные хуки (биты 1|2 — проверяются на КАЖДОЙ инструкции)
       * и trace — только интерпретатор. Глобальный exec-хук (бит 4) переживается
       * JIT-ом: каждый блок начинает с пролога-проверки (см. _compile).
       * hostCalls/probes живут в сгенерированном коде call/jmp (см. шапку). */
      if (this.dead || (c._hookMode & 3) || c.trace) {
        try {
          while (n < limit) {
            const r = c.step();
            if (r) return { reason: String(r), rip: c.rip, count: n };
            n++; c.counter++;
          }
          return { reason: 'count', rip: c.rip, count: n };
        } catch (e) { return this._fail(e, n, c); }
      }
      const T = this.blkTag, F = this.blkFn, blocks = this.blocks, noJit = this.noJit;
      try {
        while (n < limit) {
          const rip = c.rip;
          let fn = null, h = -1;
          if (typeof rip === 'number') {
            h = hshB(rip);
            fn = T[h] === rip ? F[h] : undefined;
            if (fn === undefined) {
              fn = blocks.get(rip);
              if (fn === undefined) {
                if (noJit.has(rip)) fn = null;
                else if (this._hot(rip)) fn = this._compile(rip) || null;
              }
              if (fn) { T[h] = rip; F[h] = fn; }   // негатив keeps: noJit-множество
            }
            if (fn !== undefined && fn !== null && limit - n >= fn._n) {
              this._curA = rip;
              const k = fn(c, fn._d, this);
              if (typeof k === 'string') {
                n += this._pk; c.counter += this._pk;
                return { reason: k, rip: c.rip, count: n };
              }
              if (k > 0) {
                n += k; c.counter += k;
                if (this.stats) { this.sBlk++; this.sBlkInstr += k; this.blkHit.set(rip, (this.blkHit.get(rip) || 0) + 1); }
                continue;
              }
              if (this._skip) {              // exec-хук отработал на входе в блок (пролог)
                this._skip = false; n++; c.counter++; continue;
              }
              blocks.delete(rip); T[h] = -1; F[h] = null;
              this._nojit(rip);                    // защита: блок не ретировал ни одной
            }
          }
          const r = c.step();
          if (r) return { reason: String(r), rip: c.rip, count: n };
          n++; c.counter++;
          if (this.stats) { this.sInterp++; this.stepHit.set(c.instrStart, (this.stepHit.get(c.instrStart) || 0) + 1); }
        }
        return { reason: 'count', rip: c.rip, count: n };
      } catch (e) { return this._fail(e, n, c); }
    }

    /* Общая с Cpu.run() упаковка аварии: счётчики + CpuHalt как штатный останов. */
    _fail(e, n, c) {
      e.instrCount = n; e.instrRip = c.rip;
      if (this._curA >= 0) e.instrBlock = this._curA;   // начало блока, в котором произошла авария
      if (e && e.name === 'CpuHalt') return { reason: e.reason, rip: c.rip, count: n, error: e };
      throw e;
    }

    /* Нагрев адреса: direct-mapped счётчик запусков. */
    _hot(a) {
      if (this._force) return true;         // тесты: компилировать с первого запуска
      const h = hsh(a);
      if (this.heatTag[h] !== a) { this.heatTag[h] = a; this.heatCnt[h] = 1; return false; }
      const v = this.heatCnt[h] + 1;
      if (v < 255) this.heatCnt[h] = v;
      return v >= HEAT_TH;
    }

    _flush() {
      this.blocks.clear(); this.noJit.clear(); this.pageBlk.clear();
      this.heatTag.fill(-1); this.heatCnt.fill(0);
      this.blkTag.fill(-1); this.blkFn.fill(null);
    }

    /** Вызывается из mem.onCodeInvalidate (запись в страницу с кодом). */
    invalidatePage(num) {
      const s = this.pageBlk.get(num);
      if (!s) return;
      const T = this.blkTag, F = this.blkFn;
      for (const a of s) {
        this.blocks.delete(a); this.noJit.delete(a);
        const h = hshB(a);
        if (T[h] === a) { T[h] = -1; F[h] = null; }
      }
      this.pageBlk.delete(num);
    }

    _nojit(a) {
      if (this.noJit.size >= MAX_NOJIT) {
        this.noJit.clear();
        this.blkTag.fill(-1); this.blkFn.fill(null);      // прежние адреса могут стать JIT-able
      }
      this.noJit.add(a);
      const h = hshB(a); this.blkTag[h] = -1; this.blkFn[h] = null;
    }

    /* Страницы блока: markCodePage + реестр для инвалидации. */
    _track(A, endByte) {
      const mem = this.cpu.mem;
      const numE = Math.floor(endByte / 4096);
      for (let num = Math.floor(A / 4096); ; num++) {
        let s = this.pageBlk.get(num);
        if (!s) { s = new Set(); this.pageBlk.set(num, s); }
        s.add(A);
        mem.markCodePage(num);
        if (num >= numE) break;
      }
    }

    /* Трансляция блока из A. undefined — блок не строится. */
    _compile(A) {
      const MAXI = this._maxI || MAX_I;         // тесты ограничивают блок 1 инструкцией
      if (this.blocks.size >= MAX_BLOCKS) this._flush();
      try {
        const descs = [];
        const L = ['var a=0,t=0,v=0,rx=null,al=0,ah=0,hc=null,F=c.flags;'];
        /* Пролог exec-хука: семантика интерпретатора (шаг x86.js step) — строка
           от хука = останов без ретированной инструкции; truthy = «хук обработал»
           (считается 1 инструкция, тело блока пропускается); смена rip хуком —
           ре-диспетч с нового адреса. Хук срабатывает НА ВХОДЕ в блок, а не на
           каждой инструкции: движковые хуки (armDxeDecompAccel, callGuestFn)
           ловят адрес-мишень на цели перехода = начало блока. Цена — загрузка
           и тест на блок. */
        L.push('if(c._execHook){v=c._execHook(' + A + ',c);' +
               'if(typeof v===\'string\'){j._pk=0;return v;}' +
               'if(v){j._skip=true;return 0;}' +
               'if(c.rip!==' + A + '){j._skip=true;return 0;}}');
        let addr = A, k = 0;
        for (;;) {
          if (k >= MAXI) { L.push('c.rip=' + addr + ';return ' + k + ';'); break; }
          const r = this._dec(addr, descs, k);
          if (r.g) {
            if (k === 0) { this._nojit(A); return undefined; }  // только генерик — нет смысла
            L.push(r.code);                                     // генерик завершает блок
            this._track(A, addr > A ? addr - 1 : A);
            break;
          }
          /* Обращение к памяти: c.rip выставляется на адрес ПОСЛЕ инструкции,
             как в интерпретаторе (байты к моменту доступа уже выбраны) — иначе
             дамп гостевой аварии показал бы начало блока. */
          L.push(!r.ends && MEMRE.test(r.code) ? 'c.rip=' + r.next + ';' + r.code : r.code);
          k++; addr = r.next;
          if (r.ends) { this._track(A, addr > A ? addr - 1 : A); break; }
        }
        const fn = new Function('c', 'D', 'j', L.join('\n'));
        fn._n = k; fn._d = descs; fn._a = A;
        this.blocks.set(A, fn);
        this.compiled++;
        return fn;
      } catch (e) {
        this._nojit(A);
        return undefined;
      }
    }
    /* ---------- генерик-реплей: состояние префиксов + c.execOp(op) ---------- */
    _gsrc(st, A, k) {
      let s;
      if (st.hr) {
        s = 'rx=c._rex;rx.w=' + st.w + ';rx.r=' + st.r + ';rx.x=' + st.x + ';rx.b=' + st.b +
            ';c.rex=rx;c.hasRex=true;';
      } else {
        s = 'c.rex=c._noRex;c.hasRex=false;';
      }
      s += 'c.opSize=' + st.os + ';c.adSize=' + st.as + ';c.rep=' + st.rep + ';c.lock=' + st.lock +
           ';c.seg=' + st.seg + ';';
      s += 'c.instrStart=' + A + ';c.opByte=' + st.op + ';c.rip=' + st.pa +
           ';c._fp=0;c._fmax=0;c._slot=-1;';
      s += 'v=c.execOp(' + st.op + ');';
      s += 'if(typeof v===\'string\'){j._pk=' + k + ';return v;}return ' + (k + 1) + ';';
      return s;
    }

    /* ---------- ModRM: форма операнда (compile-time) ----------
       kind: 0 = регистр; 1 = RIP-относ (константа NEXT+disp);
             2 = SIB base=5,mod=0 (a = disp32|0, возможен индекс);
             3 = [base] (+disp); 4 = [base + index*scale] (+disp). */
    _modrm(p, rr, rb, rx) {
      const mem = this.cpu.mem;
      const b = mem.readU8(p);
      const mod = b >> 6, rm3 = b & 7;
      const reg = ((b >> 3) & 7) | (rr << 3), rm = rm3 | (rb << 3);
      if (mod === 3) return { np: p + 1, kind: 0, reg, rm };
      let p2 = p + 1, base = -1, index = -1, scale = 0, disp = 0, kind;
      if (rm3 === 4) {
        const sib = mem.readU8(p2); p2++;
        scale = 1 << (sib >> 6);
        const idx = ((sib >> 3) & 7) | (rx << 3);
        const bn = sib & 7;
        if (!(idx === 4 && rx === 0)) index = idx;
        if (bn === 5 && mod === 0) {
          disp = (mem.readU8(p2) | (mem.readU8(p2 + 1) << 8) |
                  (mem.readU8(p2 + 2) << 16) | (mem.readU8(p2 + 3) << 24)) | 0;
          p2 += 4;
          kind = 2;
        } else { base = bn | (rb << 3); kind = index >= 0 ? 4 : 3; }
      } else if (mod === 0 && rm3 === 5) {
        disp = (mem.readU8(p2) | (mem.readU8(p2 + 1) << 8) |
                (mem.readU8(p2 + 2) << 16) | (mem.readU8(p2 + 3) << 24)) | 0;
        p2 += 4;
        kind = 1;
      } else { base = rm; kind = 3; }
      let hasDisp = false;
      if (mod === 1) { disp = (mem.readU8(p2) << 24) >> 24; p2++; hasDisp = true; }
      else if (mod === 2) {
        disp = (mem.readU8(p2) | (mem.readU8(p2 + 1) << 8) |
                (mem.readU8(p2 + 2) << 16) | (mem.readU8(p2 + 3) << 24)) | 0;
        p2 += 4; hasDisp = true;
      }
      return { np: p2, kind, reg, rm, base, index, scale, disp, hasDisp };
    }

    /* Последовательность операторов: вычисление a по форме d (точная копия
       арифметики Cpu.modrm, включая нормализацию адреса). NEXT — адрес после
       всей инструкции (для RIP-относительной базы). */
    _addr(d, NEXT) {
      let s = '';
      if (d.kind === 1) {
        s += 'a=' + (NEXT + d.disp) + ';';
      } else if (d.kind === 2) {
        s += 'a=' + d.disp + ';';
        if (d.index >= 0) s += this._idxT(d);
      } else {
        s += 'var h=c.rHi[' + d.base + '];a=h===0?c.rLo[' + d.base +
             ']:BigInt(h)*4294967296n+BigInt(c.rLo[' + d.base + ']);';
        if (d.index >= 0) s += this._idxT(d);
        if (d.hasDisp) s += 'a=typeof a===\'bigint\'?a+' + BigInt(d.disp) + 'n:a+(' + d.disp + ');';
      }
      s += 'a=typeof a===\'bigint\'?Number(BigInt.asUintN(64,a)):(Number.isSafeInteger(a)&&a>=0)' +
           '?a:Number(BigInt.asUintN(64,BigInt(a)));';
      return s;
    }

    _idxT(d) {
      return 'var h2=c.rHi[' + d.index + '];t=h2===0?c.rLo[' + d.index +
             ']:BigInt(h2)*4294967296n+BigInt(c.rLo[' + d.index +
             ']);a=(typeof a===\'bigint\'||typeof t===\'bigint\')?BigInt(a)+BigInt(t)*' +
             BigInt(d.scale) + 'n:a+t*' + d.scale + ';';
    }

    /* Точная (BigInt, mod 2^64) версия _addr — только для LEA, где EA является
       ДАННЫМИ, а не адресом памяти: уходящий за ноль результат обязан оборачиваться
       точно, тогда как Number-нормализация округлила бы его до 2^64 (т.е. 0).
       0x67 и сегментные префиксы в LEA идут через GEN() (as!==0 || seg!==0). */
    _addrBig(d, NEXT) {
      let s = '';
      if (d.kind === 1) {
        s += 'a=' + BigInt.asUintN(64, BigInt(NEXT + d.disp)) + 'n;';
      } else if (d.kind === 2) {
        s += 'a=' + BigInt.asUintN(64, BigInt(d.disp)) + 'n;';
        if (d.index >= 0) s += this._idxBig(d);
      } else {
        s += 'a=BigInt(c.rHi[' + d.base + '])*4294967296n+BigInt(c.rLo[' + d.base + ']);';
        if (d.index >= 0) s += this._idxBig(d);
        if (d.hasDisp) s += 'a+=BigInt(' + d.disp + ');';
      }
      return s + 'a=BigInt.asUintN(64,a);';
    }

    _idxBig(d) {
      const sc = BigInt(d.scale), hi = 4294967296n * sc;
      return 'a+=BigInt(c.rHi[' + d.index + '])*' + hi + 'n+BigInt(c.rLo[' + d.index + '])*' + sc + 'n;';
    }

    /* Байтовый доступ к GPR с compile-time развязкой AH/CH/DH vs SPL/…
       (не зависит от c.hasRex в рантайме). */
    _bget(hr, idx) {
      return (hr || idx < 4) ? '(c.rLo[' + idx + ']&0xff)'
                             : '((c.rLo[' + ((idx - 4) & 15) + ']>>>8)&0xff)';
    }
    _bset(hr, idx, e) {
      if (hr || idx < 4) return 'c.rLo[' + idx + ']=(c.rLo[' + idx + ']&0xffffff00)|((' + e + ')&0xff);';
      const j = (idx - 4) & 15;
      return 'c.rLo[' + j + ']=(c.rLo[' + j + ']&0xffff00ff)|(((' + e + ')&0xff)<<8);';
    }

    /* Источник/приёмник операнда ширины i (0..3) по форме d; dk — индекс
       дескриптора в D. Для i>=1 вызывается тот же opN/setOpN, что и в
       интерпретаторе; байт инлайнится (hasRex). */
    _src(d, dk, hr, i) {
      if (d.kind === 0) {
        if (i === 0) return this._bget(hr, d.rm);
        if (i === 1) return '(c.rLo[' + d.rm + ']&0xffff)';
        if (i === 2) return 'c.rLo[' + d.rm + ']';
        return null;                                   // i=3 — пара, не выражение
      }
      if (i === 0) return 'c.mem.readU8(D[' + dk + '].addr)';
      if (i === 1) return 'c.mem.readU16(D[' + dk + '].addr)';
      return 'c.mem.readU32(D[' + dk + '].addr)';
    }
    _dst(d, dk, hr, i, e) {
      if (d.kind === 0) {
        if (i === 0) return this._bset(hr, d.rm, e);
        if (i === 1) return 'c.rLo[' + d.rm + ']=(c.rLo[' + d.rm + ']&0xffff0000)|((' + e + ')&0xffff);';
        if (i === 2) return 'c.rLo[' + d.rm + ']=(' + e + ')>>>0;c.rHi[' + d.rm + ']=0;';
        return null;
      }
      if (i === 0) return 'c.mem.writeU8(D[' + dk + '].addr,' + e + ');';
      if (i === 1) return 'c.mem.writeU16(D[' + dk + '].addr,' + e + ');';
      return 'c.mem.writeU32(D[' + dk + '].addr,' + e + ');';
    }

    _mkD(descs, d) {
      descs.push({ rmIsReg: d.kind === 0, rm: d.kind === 0 ? d.rm : 0, addr: 0 });
      return descs.length - 1;
    }
    /* ---------- декодер одногоInstruction -> код или генерик ---------- */
    _dec(A, descs, k) {
      const mem = this.cpu.mem;
      const rb = (a) => mem.readU8(a);
      const rs8 = (a) => (mem.readU8(a) << 24) >> 24;
      const ru16 = (a) => mem.readU8(a) | (mem.readU8(a + 1) << 8);
      const rs16 = (a) => (ru16(a) << 16) >> 16;
      const ru32 = (a) => (mem.readU8(a) | (mem.readU8(a + 1) << 8) |
                           (mem.readU8(a + 2) << 16) | (mem.readU8(a + 3) << 24)) >>> 0;
      const rs32 = (a) => (mem.readU8(a) | (mem.readU8(a + 1) << 8) |
                           (mem.readU8(a + 2) << 16) | (mem.readU8(a + 3) << 24)) | 0;

      let p = A;
      let w = 0, r = 0, x = 0, b0 = 0, hr = false, os = 0, as = 0, rep = 0, lock = 0, seg = 0;
      for (;;) {
        const bb = mem.readU8(p); const t = PFX[bb];
        if (t === 0) break;
        p++;
        switch (t) {
          case 1: w = (bb >> 3) & 1; r = (bb >> 2) & 1; x = (bb >> 1) & 1; b0 = bb & 1; hr = true; break;
          case 2: os = 1; break;
          case 3: as = 1; break;
          case 4: rep = 2; break;
          case 5: rep = 1; break;
          case 6: lock = 1; break;
          default: seg = bb;
        }
        if (p - A > 12) throw new Error('jit: too many prefixes @0x' + A.toString(16));
      }
      const op = mem.readU8(p); p++;
      const st = { w, r, x, b: b0, hr, os, as, rep, lock, seg, op, pa: p };
      const GEN = () => ({ g: 1, code: this._gsrc(st, A, k) });
      if (as !== 0 || seg !== 0) return GEN();          // 0x67 / сегментные префиксы — генерик
      const I = w ? 3 : os ? 1 : 2;                      // opI()
      const K = k + 1;

      switch (op) {
        case 0x0f: {
          return this._dec0f(A, p, k, st, descs, I);
        }
        /* ---------------- ALU 0x00..0x3D: 6 форм (копия aluGroup) -------- */
        case 0x00: case 0x01: case 0x02: case 0x03:
        case 0x08: case 0x09: case 0x0a: case 0x0b:
        case 0x10: case 0x11: case 0x12: case 0x13:
        case 0x18: case 0x19: case 0x1a: case 0x1b:
        case 0x20: case 0x21: case 0x22: case 0x23:
        case 0x28: case 0x29: case 0x2a: case 0x2b:
        case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x38: case 0x39: case 0x3a: case 0x3b:
        case 0x3c: case 0x3d: {
          const opA = op >> 3, kk = op & 7;
          if (kk >= 6) return GEN();                     // unsup в интерпретаторе — пусть он
          if (kk === 4) {                                // AL, imm8
            const im = rb(p);
            const code = 'v=c.aluN(' + opA + ',c.rLo[0]&0xff,' + im + ',0);' +
              (opA !== 7 ? 'c.rLo[0]=(c.rLo[0]&0xffffff00)|v;' : '');
            return { code, next: A + (p - A) + 1, ends: false };
          }
          if (kk === 5) {                                // eAX, imm16/32
            let plo, phi, immn = 0, len;
            if (os) {
              const v16 = rs16(p); plo = v16 >>> 0; phi = v16 < 0 ? 4294967295 : 0;
              immn = ((v16 & MASKN[I]) + (v16 < 0 ? TWO32 : 0)) >>> 0;
              if (immn >= TWO32) immn -= TWO32;
              len = (p - A) + 2;
            } else {
              const v32 = ru32(p); plo = v32; phi = (v32 | 0) < 0 ? 4294967295 : 0;
              immn = v32 | 0; immn &= MASKN[I]; if (immn < 0) immn += TWO32;
              len = (p - A) + 4;
            }
            const code = (I === 3)
              ? 'c.aluP(' + opA + ',c.rLo[0],c.rHi[0],' + plo + ',' + phi + ');' +
                (opA !== 7 ? 'c.rLo[0]=c._rl;c.rHi[0]=c._rh;' : '')
              : 'v=c.aluN(' + opA + ',c.regN(0,' + I + '),' + immn + ',' + I + ');' +
                (opA !== 7 ? 'c.setRegN(0,' + I + ',v);' : '');
            return { code, next: A + len, ends: false };
          }
          const si = (kk & 1) === 0 ? 0 : I;
          const d = this._modrm(p, r, b0, x);
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          let code;
          if (si === 3) {
            if (kk === 0 || kk === 1) {
              code = pre + 'c.loadP(D[' + dk + ']);c.aluP(' + opA + ',c._ml,c._mh,c.rLo[' + d.reg +
                     '],c.rHi[' + d.reg + ']);' + (opA !== 7 ? 'c.storeP(D[' + dk + ']);' : '');
            } else {
              code = pre + 'c.loadP(D[' + dk + ']);c.aluP(' + opA + ',c.rLo[' + d.reg + '],c.rHi[' +
                     d.reg + '],c._ml,c._mh);' + (opA !== 7 ? 'c.rLo[' + d.reg + ']=c._rl;c.rHi[' + d.reg + ']=c._rh;' : '');
            }
          } else if (kk === 0 || kk === 1) {
            const src = this._src(d, dk, hr, si);
            const rg = si === 0 ? this._bget(hr, d.reg) : 'c.regN(' + d.reg + ',' + si + ')';
            code = pre + 'v=c.aluN(' + opA + ',' + src + ',' + rg + ',' + si + ');' +
                   (opA !== 7 ? this._dst(d, dk, hr, si, 'v') : '');
          } else {
            const rg = si === 0 ? this._bget(hr, d.reg) : 'c.regN(' + d.reg + ',' + si + ')';
            const src = this._src(d, dk, hr, si);
            code = pre + 'v=c.aluN(' + opA + ',' + rg + ',' + src + ',' + si + ');' +
                   (opA !== 7 ? this._setr(d.reg, hr, si, 'v') : '');
          }
          return { code, next: A + len, ends: false };
        }
        /* ---------------- push/pop r64 ------------------------------------ */
        case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
          return { code: 'c.pushP(c.rLo[' + (((op - 0x50) | (b0 << 3))) + '],c.rHi[' +
                   ((op - 0x50) | (b0 << 3)) + ']);', next: p, ends: false };
        case 0x58: case 0x59: case 0x5a: case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f:
          return { code: 'c.popPair(' + ((op - 0x58) | (b0 << 3)) + ');', next: p, ends: false };
        /* ---------------- MOVSXD r64, r/m32 (копия) ----------------------- */
        case 0x63: {
          const d = this._modrm(p, r, b0, x);
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          const src = d.kind === 0 ? 'c.rLo[' + d.rm + ']' : 'c.mem.readU32(D[' + dk + '].addr)';
          return { code: pre + 'v=' + src + ';c.rLo[' + d.reg + ']=v;c.rHi[' + d.reg + ']=v>=0x80000000?0xffffffff:0;',
                   next: A + len, ends: false };
        }
        case 0x68: {                                     // push imm32 (всегда 32 бита — копия)
          const v32 = ru32(p);
          return { code: 'c.pushP(' + v32 + ',' + ((v32 | 0) < 0 ? 4294967295 : 0) + ');',
                   next: p + 4, ends: false };
        }
        case 0x6a: {
          const v8 = rs8(p);
          return { code: 'c.pushP(' + (v8 >>> 0) + ',' + (v8 < 0 ? 4294967295 : 0) + ');',
                   next: p + 1, ends: false };
        }
        /* ---------------- jcc rel8 ---------------------------------------- */
        case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75: case 0x76: case 0x77:
        case 0x78: case 0x79: case 0x7a: case 0x7b: case 0x7c: case 0x7d: case 0x7e: case 0x7f: {
          const len = (p - A) + 1;
          const N = A + len, T = N + rs8(p);
          return { code: 'if(' + COND[op & 15] + '){c.rip=' + T + ';return ' + K + ';}c.rip=' +
                   N + ';return ' + K + ';', next: N, ends: true };
        }
        /* ---------------- группа 1: 80/81/83 (копия grp1) ----------------- */
        case 0x80: case 0x81: case 0x83: {
          const gi = op === 0x80 ? 0 : I;
          const d = this._modrm(p, r, b0, x);
          const dk = this._mkD(descs, d);
          const gop = d.reg & 7;
          if (gop >= 8) return GEN();
          const immLen = op === 0x81 ? (os ? 2 : 4) : 1;
          const len = d.np - A + immLen;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          let code;
          if (gi === 3) {
            let plo, phi, q = d.np;
            if (op === 0x83) { const v8 = rs8(q); plo = v8 >>> 0; phi = v8 < 0 ? 4294967295 : 0; }
            else if (os) { const v16 = rs16(q); plo = v16 >>> 0; phi = v16 < 0 ? 4294967295 : 0; }
            else { const v32 = ru32(q); plo = v32; phi = (v32 | 0) < 0 ? 4294967295 : 0; }
            code = pre + 'c.loadP(D[' + dk + ']);al=c._ml;ah=c._mh;c.aluP(' + gop + ',al,ah,' +
                   plo + ',' + phi + ');' + (gop !== 7 ? 'c.storeP(D[' + dk + ']);' : '');
          } else {
            let srcn, q = d.np;
            if (op === 0x81) {
              srcn = os ? ((rs16(q)) & MASKN[gi]) : ((rs32(q)) & MASKN[gi]);
              if (srcn < 0) srcn += TWO32;
            } else if (op === 0x80) srcn = rb(q);
            else { srcn = (rs8(q)) & MASKN[gi]; if (srcn < 0) srcn += TWO32; }
            code = pre + 'v=c.aluN(' + gop + ',' + this._src(d, dk, hr, gi) + ',' + srcn + ',' + gi + ');' +
                   (gop !== 7 ? this._dst(d, dk, hr, gi, 'v') : '');
          }
          return { code, next: A + len, ends: false };
        }
        /* ---------------- TEST 84/85 (копия) ------------------------------ */
        case 0x84: case 0x85: {
          const ti = op === 0x84 ? 0 : I;
          const d = this._modrm(p, r, b0, x);
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          const rg = ti === 0 ? this._bget(hr, d.reg) : 'c.regN(' + d.reg + ',' + ti + ')';
          const code = ti === 3
            ? pre + 'c.loadP(D[' + dk + ']);c.aluP(4,c._ml,c._mh,c.rLo[' + d.reg + '],c.rHi[' + d.reg + ']);'
            : pre + 'c.aluN(4,' + this._src(d, dk, hr, ti) + ',' + rg + ',' + ti + ');';
          return { code, next: A + len, ends: false };
        }
        /* ---------------- MOV 88/89/8A/8B (копия) ------------------------- */
        case 0x88: case 0x89: case 0x8a: case 0x8b: {
          const mi = (op & 1) ? I : 0;
          const d = this._modrm(p, r, b0, x);
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          let code;
          if ((op & 2) === 0) {                          // MOV r/m, r
            if (mi === 3) {
              code = d.kind === 0
                ? 'c.rLo[' + d.rm + ']=c.rLo[' + d.reg + '];c.rHi[' + d.rm + ']=c.rHi[' + d.reg + '];'
                : pre + 'c.mem.writePair(D[' + dk + '].addr,c.rLo[' + d.reg + '],c.rHi[' + d.reg + ']);';
            } else {
              code = pre + this._dst(d, dk, hr, mi, this._srcreg(d.reg, hr, mi));
            }
          } else {                                       // MOV r, r/m
            if (mi === 3) {
              code = d.kind === 0
                ? 'c.rLo[' + d.reg + ']=c.rLo[' + d.rm + '];c.rHi[' + d.reg + ']=c.rHi[' + d.rm + '];'
                : pre + 'c.mem.readPair(D[' + dk + '].addr,c._p2);c.rLo[' + d.reg + ']=c._p2[0];c.rHi[' + d.reg + ']=c._p2[1];';
            } else {
              code = pre + this._setr(d.reg, hr, mi, this._src(d, dk, hr, mi));
            }
          }
          return { code, next: A + len, ends: false };
        }
        /* ---------------- LEA (копия) ------------------------------------- */
        case 0x8d: {
          const d = this._modrm(p, r, b0, x);
          if (d.kind === 0) return GEN();                // unsup 'LEA reg,reg'
          const len = d.np - A;
          const W = w ? 3 : os ? 1 : 2;
          const ev = W === 3 ? 'a' : W === 2 ? 'Number(a&0xffffffffn)' : 'Number(a&0xffffn)';
          return { code: this._addrBig(d, A + len) + 'c.setRegN(' + d.reg + ',' + W + ',' + ev + ');',
                   next: A + len, ends: false };
        }
        /* ---------------- сдвиги C0/C1/D0/D1/D2/D3 (копия grpShift) --------
           Спец-эмиттер только для shl/shr/sal/sar (reg field >= 4) — они и в
           интерпретаторе идут числовым путём; rol/ror/rcl/rcr — генерик. */
        case 0xc0: case 0xc1: case 0xd0: case 0xd1: case 0xd2: case 0xd3: {
          const mode = (op === 0xc0 || op === 0xc1) ? 2 : (op === 0xd0 || op === 0xd1) ? 0 : 1;
          const si = (op === 0xc0 || op === 0xd0) ? 0 : I;
          const d = this._modrm(p, r, b0, x);
          const gop = d.reg & 7;
          if (gop < 4) return GEN();
          const dk = this._mkD(descs, d);
          const len = d.np - A + (mode === 2 ? 1 : 0);
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          const cmask = si === 3 ? 63 : 31;
          const ce = mode === 0 ? '1' : mode === 1 ? '(c.rLo[1]&' + cmask + ')'
                                                  : String(rb(d.np) & cmask);
          const fn = gop === 5 ? 'shr' : gop === 7 ? 'sar' : 'shl';
          let code;
          if (si === 3) {
            code = pre + 'c.loadP(D[' + dk + ']);c.' + fn + 'P(c._ml,c._mh,' + ce + ');c.storeP(D[' + dk + ']);';
          } else {
            code = pre + 'v=c.' + fn + 'N(' + this._src(d, dk, hr, si) + ',' + ce + ',' + si + ');' +
                   this._dst(d, dk, hr, si, 'v');
          }
          return { code, next: A + len, ends: false };
        }
        /* ---------------- mov r8/r, imm ----------------------------------- */
        case 0xb0: case 0xb1: case 0xb2: case 0xb3: case 0xb4: case 0xb5: case 0xb6: case 0xb7:
          return { code: this._bset(hr, (op - 0xb0) | (b0 << 3), String(rb(p))), next: p + 1, ends: false };
        case 0xb8: case 0xb9: case 0xba: case 0xbb: case 0xbc: case 0xbd: case 0xbe: case 0xbf: {
          const rg = (op - 0xb8) | (b0 << 3);
          if (w) return { code: 'c.rLo[' + rg + ']=' + ru32(p) + ';c.rHi[' + rg + ']=' + ru32(p + 4) + ';',
                          next: p + 8, ends: false };
          if (os) return { code: 'c.rLo[' + rg + ']=(c.rLo[' + rg + ']&0xffff0000)|' + ru16(p) + ';',
                           next: p + 2, ends: false };
          return { code: 'c.rLo[' + rg + ']=' + ru32(p) + ';c.rHi[' + rg + ']=0;', next: p + 4, ends: false };
        }
        /* ---------------- ret / ret imm ----------------------------------- */
        case 0xc2: {
          const nn = ru16(p);
          return { code: 'v=c.popN();c.pa(c.rLo[4],c.rHi[4],' + nn + ',0);c.rLo[4]=c._pl;c.rHi[4]=c._ph;c.rip=v;return ' + K + ';',
                   next: p + 2, ends: true };
        }
        case 0xc3:
          return { code: 'c.rip=c.popN();return ' + K + ';', next: p, ends: true };
        /* ---------------- mov r/m8/16/32/64, imm (C6/C7) ------------------ */
        case 0xc6: {
          const d = this._modrm(p, r, b0, x);
          const dk = this._mkD(descs, d);
          const len = d.np - A + 1;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          return { code: pre + this._dst(d, dk, hr, 0, String(rb(d.np))), next: A + len, ends: false };
        }
        case 0xc7: {
          const d = this._modrm(p, r, b0, x);
          const dk = this._mkD(descs, d);
          const immLen = os ? 2 : 4;
          const len = d.np - A + immLen;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          let code;
          if (I === 3) {
            const v32 = ru32(d.np);
            code = pre + 'c._rl=' + v32 + ';c._rh=' + ((v32 | 0) < 0 ? 4294967295 : 0) + ';c.storeP(D[' + dk + ']);';
          } else {
            let immn = os ? rs16(d.np) : rs32(d.np);
            immn &= MASKN[I]; if (immn < 0) immn += TWO32;
            code = pre + this._dst(d, dk, hr, I, String(immn));
          }
          return { code, next: A + len, ends: false };
        }
        /* ---------------- jmp/call rel ------------------------------------ */
        case 0xe8: {
          const len = (p - A) + 4, N = A + len, T = N + rs32(p);
          const chk = this.cpu._hcAny ? this._hcT(T, true, N, K) : '';
          return { code: chk + 'c.pushNum(' + N + ');c.rip=' + T + ';return ' + K + ';',
                   next: N, ends: true };
        }
        case 0xe9: {
          const len = (p - A) + 4, N = A + len, T = N + rs32(p);
          const chk = this.cpu._hcAny ? this._hcT(T, false, N, K) : '';
          return { code: chk + 'c.rip=' + T + ';return ' + K + ';', next: N, ends: true };
        }
        case 0xeb: {
          const len = (p - A) + 1, N = A + len, T = N + rs8(p);
          return { code: 'c.rip=' + T + ';return ' + K + ';', next: N, ends: true };
        }
        /* ---------------- XCHG rAX, r (копия; 0x90 без REX.B — тоже операция) */
        case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97: {
          const idx = ((b0 ? 1 : 0) << 3) | (op - 0x90);
          let code;
          if (idx === 0) code = w ? '' : 'c.rHi[0]=0;';
          else if (w) code = 't=c.regN(0,3);v=c.regN(' + idx + ',3);c.setRegN(0,3,v);c.setRegN(' + idx + ',3,t);';
          else code = 't=c.rLo[0];c.rLo[0]=c.rLo[' + idx + '];c.rHi[0]=0;c.rLo[' + idx + ']=t;c.rHi[' + idx + ']=0;';
          return { code, next: p, ends: false };
        }
        /* ---------------- LEAVE (исправленная семантика: RSP=RBP; POP RBP) -- */
        case 0xc9:
          return { code: 'c.rLo[4]=c.rLo[5];c.rHi[4]=c.rHi[5];c.popPair(5);', next: p, ends: false };
        /* ---------------- INC/DEC r/m8 (копия) ----------------------------- */
        case 0xfe: {
          const d = this._modrm(p, r, b0, x);
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          const fn2 = (d.reg & 7) === 0 ? 'inc' : 'dec';
          return { code: pre + this._dst(d, dk, hr, 0, 'c.' + fn2 + 'N(' + this._src(d, dk, hr, 0) + ',0)'),
                   next: A + len, ends: false };
        }
        /* ---------------- группа 3: F6/F7 (копия grp3) ---------------------
           TEST/NOT/NEG/MUL/IMUL числовым путём (i<=2); i=3 — aluP для TEST/NOT/NEG;
           DIV/IDIV и 64-битные MUL/IMUL остаются на генерике. */
        case 0xf6: case 0xf7: {
          const si = op === 0xf6 ? 0 : I;
          const pk = rb(p) >> 3 & 7;                     // reg field без учёта REX.r (как в grp3)
          const immLen = pk < 2 ? (op === 0xf6 ? 1 : (os ? 2 : 4)) : 0;
          const d = this._modrm(p, r, b0, x);
          const gop = d.reg & 7;
          if (gop >= 6) return GEN();
          const dk = this._mkD(descs, d);
          const len = d.np - A + immLen;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          if (si === 3) {
            if (gop === 0 || gop === 1) {
              let plo, phi, q = d.np;
              if (op === 0xf6) { const v8 = rs8(q); plo = v8 >>> 0; phi = v8 < 0 ? 4294967295 : 0; }
              else if (os) { const v16 = rs16(q); plo = v16 >>> 0; phi = v16 < 0 ? 4294967295 : 0; }
              else { const v32 = ru32(q); plo = v32; phi = (v32 | 0) < 0 ? 4294967295 : 0; }
              return { code: pre + 'c.loadP(D[' + dk + ']);c.aluP(4,c._ml,c._mh,' + plo + ',' + phi + ');',
                       next: A + len, ends: false };
            }
            if (gop === 2) {
              return { code: pre + 'c.loadP(D[' + dk + ']);c._rl=(~c._ml)>>>0;c._rh=(~c._mh)>>>0;c.storeP(D[' + dk + ']);',
                       next: A + len, ends: false };
            }
            if (gop === 3) {
              return { code: pre + 'c.loadP(D[' + dk + ']);c.aluP(5,0,0,c._ml,c._mh);c.storeP(D[' + dk + ']);',
                       next: A + len, ends: false };
            }
            return GEN();
          }
          const srcE = this._src(d, dk, hr, si);
          let code;
          if (gop === 0 || gop === 1) {
            let immn = op === 0xf6 ? rb(d.np) : (os ? rs16(d.np) : rs32(d.np));
            immn &= MASKN[si]; if (immn < 0) immn += TWO32;
            code = pre + 'c.aluN(4,' + srcE + ',' + immn + ',' + si + ');';
          } else if (gop === 2) {
            code = pre + this._dst(d, dk, hr, si, '((~' + srcE + ')&0x' + MASKN[si].toString(16) + ')>>>0');
          } else if (gop === 3) {
            code = pre + this._dst(d, dk, hr, si, 'c.aluN(5,0,' + srcE + ',' + si + ')');
          } else {
            code = pre + 'c.mulOneN(' + srcE + ',' + si + ',' + (gop === 5 ? 'true' : 'false') + ');';
          }
          return { code, next: A + len, ends: false };
        }
        /* ---------------- флаговые 1-байтные ------------------------------ */
        case 0xf5: return { code: 'c.flags.cf^=1;', next: p, ends: false };
        case 0xf8: return { code: 'c.flags.cf=0;', next: p, ends: false };
        case 0xf9: return { code: 'c.flags.cf=1;', next: p, ends: false };
        case 0xfa: return { code: 'c.flags.if=0;', next: p, ends: false };
        case 0xfb: return { code: 'c.flags.if=1;', next: p, ends: false };
        case 0xfc: return { code: 'c.flags.df=0;', next: p, ends: false };
        case 0xfd: return { code: 'c.flags.df=1;', next: p, ends: false };
        /* ---------------- FF: inc/dec/call/jmp/push r/m (копия) ----------- */
        case 0xff: {
          const d = this._modrm(p, r, b0, x);
          const dk = this._mkD(descs, d);
          const gop = d.reg & 7;
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          if (gop === 0 || gop === 1) {
            const fn2 = gop === 0 ? 'inc' : 'dec';
            let code;
            if (I === 3) {
              code = pre + 'c.loadP(D[' + dk + ']);c.' + fn2 + 'P(c._ml,c._mh);c.storeP(D[' + dk + ']);';
            } else {
              code = pre + 'v=' + this._src(d, dk, hr, I) + ';' +
                     this._dst(d, dk, hr, I, 'c.' + fn2 + 'N(v,' + I + ')');
            }
            return { code, next: A + len, ends: false };
          }
          if (gop === 2) {
            const N = A + len;
            return { code: pre + 'c.loadP(D[' + dk + ']);a=c._ml+c._mh*4294967296;' +
                     (this.cpu._hcAny ? this._hcT('a', true, N, K) : '') +
                     'c.pushNum(' + N + ');c.rip=a;return ' + K + ';',
                     next: N, ends: true };
          }
          if (gop === 3) {
            if (d.kind === 0) return GEN();              // mod=3: устаревший m.addr — пусть интерпретатор
            return { code: pre + 'c.mem.readPair(D[' + dk + '].addr,c._p2);c.rip=c._p2[0]+c._p2[1]*4294967296;return ' + K + ';',
                     next: A + len, ends: true };
          }
          if (gop === 4 || gop === 5) {
            return { code: pre + 'c.loadP(D[' + dk + ']);a=c._ml+c._mh*4294967296;' +
                     (this.cpu._hcAny ? this._hcT('a', false, A + len, K) : '') +
                     'c.rip=a;return ' + K + ';',
                     next: A + len, ends: true };
          }
          if (gop === 6) return { code: pre + 'c.loadP(D[' + dk + ']);c.pushP(c._ml,c._mh);', next: A + len, ends: false };
          return GEN();
        }
        default: return GEN();
      }
    }

    /* ---------- карта 0x0F: подмножество спец-кейсов + генерик ----------- */
    _dec0f(A, p, k, st, descs, I) {
      const mem = this.cpu.mem;
      const rs32 = (a) => (mem.readU8(a) | (mem.readU8(a + 1) << 8) |
                           (mem.readU8(a + 2) << 16) | (mem.readU8(a + 3) << 24)) | 0;
      const q = mem.readU8(p); const p2 = p + 1;
      const r = st.r, b0 = st.b, x = st.x, hr = st.hr;
      const GEN = () => ({ g: 1, code: this._gsrc(st, A, k) });
      const K = k + 1;
      switch (q) {
        case 0x08: case 0x09:                            // INVD/WBINVD — NOP
          return { code: '', next: p2, ends: false };
        case 0x00: case 0x0d: case 0x1e: case 0x1f: {    // SLDT/… , PREFETCH, ENDBR64, NOP — consume modrm
          const d = this._modrm(p2, r, b0, x);
          return { code: '', next: d.np, ends: false };
        }
        case 0x40: case 0x41: case 0x42: case 0x43: case 0x44: case 0x45: case 0x46: case 0x47:
        case 0x48: case 0x49: case 0x4a: case 0x4b: case 0x4c: case 0x4d: case 0x4e: case 0x4f: {
          const d = this._modrm(p2, r, b0, x);          // CMOVcc
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          const body = I === 3
            ? pre + 'c.loadP(D[' + dk + ']);c.rLo[' + d.reg + ']=c._ml;c.rHi[' + d.reg + ']=c._mh;'
            : pre + this._setr(d.reg, hr, I, this._src(d, dk, hr, I));
          return { code: 'if(' + COND[q & 15] + '){' + body + '}', next: A + len, ends: false };
        }
        case 0x80: case 0x81: case 0x82: case 0x83: case 0x84: case 0x85: case 0x86: case 0x87:
        case 0x88: case 0x89: case 0x8a: case 0x8b: case 0x8c: case 0x8d: case 0x8e: case 0x8f: {
          const len = (p2 - A) + 4, N = A + len, T = N + rs32(p2);
          return { code: 'if(' + COND[q & 15] + '){c.rip=' + T + ';return ' + K + ';}c.rip=' +
                   N + ';return ' + K + ';', next: N, ends: true };
        }
        case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
        case 0x98: case 0x99: case 0x9a: case 0x9b: case 0x9c: case 0x9d: case 0x9e: case 0x9f: {
          const d = this._modrm(p2, r, b0, x);          // SETcc r/m8
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          return { code: pre + this._dst(d, dk, hr, 0, '(' + COND[q & 15] + '?1:0)'), next: A + len, ends: false };
        }
        case 0xaf: {                                     // IMUL r, r/m (числовой путь i<=2)
          const d = this._modrm(p2, r, b0, x);
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          if (I === 3) return GEN();                     // 64-бит — BigInt-путь интерпретатора
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          return { code: pre + 'c.imul2N(' + d.reg + ',' + this._src(d, dk, hr, I) + ',' + I + ');',
                   next: A + len, ends: false };
        }
        case 0xb6: case 0xb7: {                         // MOVZX
          const d = this._modrm(p2, r, b0, x);
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          return { code: pre + 'c.setRegN(' + d.reg + ',' + I + ',' + this._src(d, dk, hr, q === 0xb6 ? 0 : 1) + ');',
                   next: A + len, ends: false };
        }
        case 0xbe: case 0xbf: {                         // MOVSX
          const d = this._modrm(p2, r, b0, x);
          const dk = this._mkD(descs, d);
          const len = d.np - A;
          const pre = d.kind !== 0 ? this._addr(d, A + len) + 'D[' + dk + '].addr=a;' : '';
          const src = this._src(d, dk, hr, q === 0xbe ? 0 : 1);
          const sh = q === 0xbe ? 24 : 16;
          const code = I === 3
            ? pre + 'v=((' + src + ')<<' + sh + ')>>' + sh + ';c.rLo[' + d.reg + ']=v>>>0;c.rHi[' + d.reg + ']=v<0?4294967295:0;'
            : pre + 'v=((' + src + ')<<' + sh + ')>>' + sh + ';c.setRegN(' + d.reg + ',' + I + ',v>>>0);';
          return { code, next: A + len, ends: false };
        }
        default: return GEN();
      }
    }

    /* Проверка hostCall/probe на цели CALL/JMP — точное зеркало x86.js:
       rip уже ПОСЛЕ инструкции; hostCall важнее probe; probe вызывается до push;
       строка из callHost — штатная остановка (_pk для счётчика run). Включается
       на КОМПИЛЯЦИИ по cpu._hcAny: первая регистрация hostCall()/probeCall()
       сбрасывает кэш блоков (Jit._flush), поэтому блоки без проверки после
       регистрации не исполняются. Дальше регистрации видны динамически:
       в проверенном коде maps читаются в рантайме (c.hostCalls/c.probes). */
    _hcT(t, isCall, N, K) {
      return 'c.rip=' + N + ';' +
        'if(c.hostCalls.size){hc=c.hostCalls.get(' + t + ');if(hc){v=c.callHost(' + t + ',' +
        (isCall ? 'true' : 'false') +
        ');if(typeof v===\'string\'){j._pk=' + (K - 1) + ';return v;}return ' + K + ';}}' +
        'if(c.probes.size){hc=c.probes.get(' + t + ');if(hc)hc(c,' + t + ');}';
    }

    /* ---------- регистровые выражения/присваивания ширины i ---------- */
    _setr(idx, hr, i, e) {
      if (i === 0) return this._bset(hr, idx, e);
      if (i === 1) return 'c.rLo[' + idx + ']=(c.rLo[' + idx + ']&0xffff0000)|((' + e + ')&0xffff);';
      if (i === 2) return 'c.rLo[' + idx + ']=(' + e + ')>>>0;c.rHi[' + idx + ']=0;';
      return 'c.setRegN(' + idx + ',3,' + e + ');';
    }
    _srcreg(idx, hr, i) {
      if (i === 0) return this._bget(hr, idx);
      if (i === 1) return '(c.rLo[' + idx + ']&0xffff)';
      return 'c.rLo[' + idx + ']';
    }
  }

  global.Jit = Jit;
  if (typeof module !== 'undefined' && module.exports) module.exports = { Jit };
})(typeof window !== 'undefined' ? window : globalThis);
