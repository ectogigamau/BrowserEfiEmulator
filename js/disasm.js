/* js/disasm.js — компактный линейный дизассемблер x86-64 (Intel syntax).
 *
 * Назначение: показать в UI код вокруг RIP на паузе (вкладка Registers).
 * Цель — корректная ДЛИНА инструкций (листинг около RIP не «разъезжается»)
 * и читаемый текст для кода, который реально генерируют компиляторы EDK2:
 * GPR-операции, ветвления, SIB/RIP-адресация, endbr64, базовый SSE.
 * Неизвестные опкоды печатаются как «?? 0xNN» / «0f NN» с корректно
 * потреблёнными modrm/imm там, где форма известна.
 *
 * API:
 *   Dis.decode(rd, addr) -> { len, bytes, text } | null   (null — байт не читается)
 *   Dis.context(rd, rip, moduleAt) -> { loc, rows: [{ addr, a, b, t, cur }] }
 *     rd(addr) -> байт | -1;  moduleAt(addr) -> { name, base, entry } | null (опц.)
 *
 * Окно: вперёд от RIP; назад — цепочка декодирования, заканчивающаяся РОВНО
 * на RIP (старт перебирается от rip-64), поэтому предыдущие строки выровнены
 * по границам инструкций.
 */
(function (global) {
  'use strict';

  const G8  = ['al','cl','dl','bl','spl','bpl','sil','dil','r8b','r9b','r10b','r11b','r12b','r13b','r14b','r15b'];
  const G16 = ['ax','cx','dx','bx','sp','bp','si','di','r8w','r9w','r10w','r11w','r12w','r13w','r14w','r15w'];
  const G32 = ['eax','ecx','edx','ebx','esp','ebp','esi','edi','r8d','r9d','r10d','r11d','r12d','r13d','r14d','r15d'];
  const G64 = ['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15'];
  const ALU  = ['add','or','adc','sbb','and','sub','xor','cmp'];
  const CC   = ['o','no','b','ae','e','ne','be','a','s','ns','p','np','l','ge','le','g'];
  const SH   = ['rol','ror','rcl','rcr','shl','shr','shl','sar'];
  const SREG = ['es','cs','ss','ds','fs','gs','?','?'];
  /* SSE 0F: [mnemonic, dir(dir=1 — сначала r/m), imm8?] */
  const SSE = {
    0x10:['movups',0], 0x11:['movups',1], 0x12:['movlps',0],  0x13:['movlps',1],
    0x14:['unpcklps',0], 0x15:['unpckhps',0], 0x16:['movlhps',0], 0x17:['movhps',1],
    0x28:['movaps',0], 0x29:['movaps',1], 0x2a:['cvtsi2xx',0], 0x2b:['movntps',1],
    0x2c:['cvtt2si',0], 0x2d:['cvt2si',0],
    0x54:['andps',0], 0x55:['andnps',0], 0x56:['orps',0],   0x57:['xorps',0],
    0x58:['addps',0], 0x59:['mulps',0],  0x5a:['cvtps2pd',0], 0x5c:['subps',0],
    0x5d:['minps',0], 0x5e:['divps',0],  0x5f:['maxps',0],
    0x6e:['movd',0],   0x6f:['movq',0],  0x74:['pcmpeqb',0], 0x75:['pcmpeqw',0],
    0x76:['pcmpeqd',0], 0x7e:['movq',1], 0xc2:['cmpps',0,1], 0xc6:['shufps',0,1],
    0xd6:['movq',1],   0xdb:['pand',0],  0xdf:['pandn',0],   0xeb:['por',0],
    0xef:['pxor',0],   0xf9:['psubd',0], 0xfa:['psubb',0],   0xfb:['psubw',0],
    0xfc:['paddb',0],  0xfd:['paddw',0], 0xfe:['paddd',0]
  };
  const hx = (n, w) => (n >>> 0).toString(16).padStart(w || 2, '0');
  const gname = (i, sz) => (sz === 8 ? G64 : sz === 2 ? G16 : sz === 1 ? G8 : G32)[i & 15];
  const xg = (i) => 'xmm' + (i & 15);
  const swW = (s) => s === 8 ? 'qword' : s === 2 ? 'word' : s === 1 ? 'byte' : 'dword';

  /* одна инструкция по адресу start; rd(addr) -> байт | -1 */
  function decode(rd, start) {
    if (rd(start) < 0) return null;
    let p = start, rex = 0, o16 = false, a16 = false, f3c = false, pre = '';
    const gb = () => { const v = rd(p); p++; return v; };
    const d16 = () => (gb() | (gb() << 8));
    const d32 = () => (gb() | (gb() << 8) | (gb() << 16) | (gb() << 24));
    const i8s = () => (gb() << 24) >> 24;
    const off = (v) => v < 0 ? ' - 0x' + (-v).toString(16) : v ? ' + 0x' + v.toString(16) : '';
    const f8 = (v) => v < 0 ? '-0x' + (-v).toString(16) : '0x' + v.toString(16);
    for (;;) {
      const c = rd(p);
      if (c >= 0x40 && c <= 0x4f) { rex = c; p++; continue; }
      if (c === 0x66) { o16 = true; p++; continue; }
      if (c === 0x67) { a16 = true; p++; continue; }
      if (c === 0xf0) { pre += 'lock '; p++; continue; }
      if (c === 0xf2) { pre += 'repn '; p++; continue; }
      if (c === 0xf3) { f3c = true; pre += 'rep '; p++; continue; }
      const sg = { 0x26:'es ', 0x2e:'cs ', 0x36:'ss ', 0x3e:'ds ', 0x64:'gs ', 0x65:'gs ' }[c];
      if (sg) { pre += sg; p++; continue; }
      break;
    }
    const W = (rex & 8) ? 8 : (o16 ? 2 : 4);
    const R = (rex >> 2) & 1, X = (rex >> 1) & 1, B = rex & 1;
    let ripD = null;                       // смещение для [rip+disp32] (цель дописывается в конце)
    const immW = () => '0x' + (W === 2 ? (d16() >>> 0).toString(16) : (d32() >>> 0).toString(16));
    function modrm() {
      const m = gb(), md = m >> 6, reg = (m >> 3) & 7, rm = m & 7;
      if (md === 3) return { mem: null, regNum: (R << 3) | reg, rmNum: (B << 3) | rm };
      let s = '';
      if (md === 0 && rm === 5) {
        ripD = d32();
        return { mem: '[rip' + off(ripD) + ']', regNum: (R << 3) | reg, rmNum: rm, rip: true };
      }
      if (rm === 4) {                      // SIB
        const sib = gb(), ss = sib >> 6, idx = (sib >> 3) & 7, bs = sib & 7;
        s = (bs === 5 && md === 0) ? '0x' + (d32() >>> 0).toString(16) : gname((B << 3) | bs, 8);
        if (idx !== 4) s += '+' + gname((X << 3) | idx, 8) + (ss ? '*' + (1 << ss) : '');
        if (md === 1) s += off(i8s()); else if (md === 2) s += off(d32());
        return { mem: '[' + s + ']', regNum: (R << 3) | reg, rmNum: rm };
      }
      s = gname((B << 3) | rm, 8);
      if (md === 1) s += off(i8s()); else if (md === 2) s += off(d32());
      return { mem: '[' + s + ']', regNum: (R << 3) | reg, rmNum: rm };
    }
    /* r/m как текст: память — с префиксом размера, регистр — по размеру */
    const rmo = (m, sz) => m.mem ? swW(sz) + ' ptr ' + m.mem : gname(m.rmNum, sz);
    const op = gb();
    let txt = '', rel = null;
    if (op < 0x40 && ((op & 7) < 4 || (op & 7) === 5)) {   // ALU-группа 00-3F (6=сегм./7=nop-спец., 0x0f — escape)
      const nm = ALU[op >> 3];
      if (op & 4) {
        txt = nm + ' ' + ((op & 1) ? gname(0, W) + ',' + immW() : 'al,0x' + hx(gb()));
      } else {
        const sz = (op & 1) ? W : 1, m = modrm();
        const rg = gname(m.regNum, sz), rm = rmo(m, sz);
        txt = nm + ' ' + ((op & 2) ? rg + ',' + rm : rm + ',' + rg);
      }
    } else if (op === 0x0f) {
      const o2 = gb();
      if (o2 >= 0x80 && o2 <= 0x8f) { rel = d32(); txt = 'j' + CC[o2 - 0x80]; }
      else if (o2 >= 0x90 && o2 <= 0x9f) txt = 'set' + CC[o2 - 0x90] + ' ' + rmo(modrm(), 1);
      else if (o2 >= 0x40 && o2 <= 0x4f) { const m = modrm();
        txt = 'cmov' + CC[o2 - 0x40] + ' ' + gname(m.regNum, W) + ',' + rmo(m, W); }
      else txt = ext0f(o2);
      function ext0f(o2) {                              // расширенные 0F-опкоды
        switch (o2) {
          case 0x01: { const m = modrm(); return '0f 01 /' + (m.regNum & 7) + ' ' + (m.mem || gname(m.rmNum, 8)); }
          case 0x04: gb(); return 'smm';
          case 0x05: return 'syscall';
          case 0x06: return 'clts';
          case 0x07: return 'sysret';
          case 0x08: return 'invd';
          case 0x09: return 'wbinvd';
          case 0x0b: return 'ud2';
          case 0x0d: { const m = modrm(); return 'prefetch ' + (m.mem || gname(m.rmNum, 8)); }
          case 0x0e: return 'femms';
          case 0x1e: { const nx = rd(p);
            if (nx === 0xfa || nx === 0xfb) { gb(); return nx === 0xfa ? 'endbr64' : 'endbr32'; }
            const m = modrm(); return 'nop ' + rmo(m, W); }
          case 0x1f: { const m = modrm(); return 'nop ' + rmo(m, W); }
          case 0x20: { const m = modrm(); return 'mov ' + gname(m.rmNum, 8) + ',cr' + m.regNum; }
          case 0x21: { const m = modrm(); return 'mov ' + gname(m.rmNum, 8) + ',dr' + m.regNum; }
          case 0x22: { const m = modrm(); return 'mov cr' + m.regNum + ',' + gname(m.rmNum, 8); }
          case 0x23: { const m = modrm(); return 'mov dr' + m.regNum + ',' + gname(m.rmNum, 8); }
          case 0x30: return 'wrmsr';
          case 0x31: return 'rdtsc';
          case 0x32: return 'rdmsr';
          case 0x33: return 'rdpmc';
          case 0x34: return 'sysenter';
          case 0x35: return 'sysexit';
          case 0xa0: return 'push fs';
          case 0xa1: return 'pop fs';
          case 0xa2: return 'cpuid';
          case 0xa8: return 'push gs';
          case 0xa9: return 'pop gs';
          case 0xaf: { const m = modrm(); return 'imul ' + gname(m.regNum, W) + ',' + rmo(m, W); }
          case 0xb0: { const m = modrm(); return 'cmpxchg ' + rmo(m, W); }
          case 0xb1: { const m = modrm(); return 'cmpxchg8b ' + rmo(m, 8); }
          case 0xb6: case 0xb7: { const m = modrm();
            return 'movzx ' + gname(m.regNum, W) + ',' + rmo(m, o2 === 0xb6 ? 1 : 2); }
          case 0xb9: return 'ud1 ' + rmo(modrm(), W);
          case 0xba: { const m = modrm();
            return ['bt','bts','btr','btc'][m.regNum & 3] + ' ' + rmo(m, W) + ',0x' + hx(gb()); }
          case 0xbb: { const m = modrm(); return 'btc ' + rmo(m, W) + ',' + gname(m.regNum, W); }
          case 0xbc: { const m = modrm(); return 'bsf ' + gname(m.regNum, W) + ',' + rmo(m, W); }
          case 0xbd: { const m = modrm(); return 'bsr ' + gname(m.regNum, W) + ',' + rmo(m, W); }
          case 0xbe: case 0xbf: { const m = modrm();
            return 'movsx ' + gname(m.regNum, W) + ',' + rmo(m, o2 === 0xbe ? 1 : 2); }
          case 0xa3: { const m = modrm(); return 'bt ' + rmo(m, W) + ',' + gname(m.regNum, W); }
          case 0xab: { const m = modrm(); return 'bts ' + rmo(m, W) + ',' + gname(m.regNum, W); }
          case 0xb3: { const m = modrm(); return 'btr ' + rmo(m, W) + ',' + gname(m.regNum, W); }
          case 0xc0: case 0xc1: { const m = modrm();
            return 'xadd ' + rmo(m, W) + ',' + gname(m.regNum, W); }
          case 0xa4: { const m = modrm();
            return 'shld ' + gname(m.regNum, W) + ',' + rmo(m, W) + ',0x' + hx(gb()); }
          case 0xac: { const m = modrm();
            return 'shrd ' + gname(m.regNum, W) + ',' + rmo(m, W) + ',0x' + hx(gb()); }
          case 0xae: { const m = modrm();
            const nm = { 0:'fxsave', 1:'fxrstor', 2:'ldmxcsr', 3:'stmxcsr', 16:'xsave', 17:'xrstor',
                         20:'xsaveopt', 22:'xsavec', 23:'xsaves', 24:'xrstors' }[m.regNum] || ('0f ae /' + m.regNum);
            return nm + ' ' + (m.mem || gname(m.rmNum, 8)); }
          case 0xc7: { const m = modrm();
            return ((m.regNum & 7) === 3 ? 'cmpxchg16b ' : 'cmpxchg8b ') + (m.mem || gname(m.rmNum, 8)); }
          case 0xc8: case 0xc9: case 0xca: case 0xcb: case 0xcc: case 0xcd: case 0xce: case 0xcf:
            return 'bswap ' + gname((o2 - 0xc8) | (B << 3), W);
          case 0x70: case 0x71: case 0x72: case 0x73: modrm(); gb(); return '0f ' + hx(o2) + ' (mmx)';
          case 0x38: case 0x3a: { const o3 = gb(); const m = modrm(); if (o2 === 0x3a) gb();
            return '0f ' + hx(o2) + ' ' + hx(o3) + ' ' + (m.mem || xg(m.rmNum)); }
          default: {
            const e = SSE[o2];
            const m = modrm();
            if (e && e[2]) gb();
            const nm = e ? e[0] : '0f ' + hx(o2);
            if (!e) return nm + ' ' + xg(m.regNum) + ',' + (m.mem || xg(m.rmNum));
            if (o2 === 0x7e && f3c) return 'movntdq ' + 'xmmword ptr ' + m.mem + ',' + xg(m.regNum);
            if (nm === 'movq' || nm === 'movd') {          // 6e/6f/7e: xmm <-> r/m (размер по 66/REX.W)
              const szz = nm === 'movq' || W === 8 ? 8 : 4;
              const g = m.mem ? swW(szz) + ' ptr ' + m.mem : gname(m.rmNum, szz);
              const dir = o2 === 0x6e ? 0 : (o16 ? 0 : 1);  // 66-версии: xmm — приёмник
              return nm + ' ' + (dir ? g + ',' + xg(m.regNum) : xg(m.regNum) + ',' + g);
            }
            const A = xg(m.regNum), Bq = m.mem ? 'xmmword ptr ' + m.mem : xg(m.rmNum);
            if (nm === 'cvtsi2xx') return nm + ' ' + A + ',' + (m.mem ? rmo(m, W === 8 ? 8 : 4) : gname(m.rmNum, W === 8 ? 8 : 4));
            if (nm === 'cvtt2si' || nm === 'cvt2si') return nm + ' ' + gname(m.regNum, 8) + ',' + Bq;
            return nm + ' ' + (e[1] ? Bq + ',' + A : A + ',' + Bq);
          }
        }
      }
    } else switch (op) {
      case 0x18: case 0x1f: { const m = modrm(); txt = 'nop ' + rmo(m, W); break; }
      case 0x40: case 0x41: case 0x42: case 0x43: case 0x44: case 0x45: case 0x46: case 0x47:
      case 0x48: case 0x49: case 0x4a: case 0x4b: case 0x4c: case 0x4d: case 0x4e: case 0x4f:
        txt = '??? rex'; break;                                       // REX без опкода
      case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
      case 0x58: case 0x59: case 0x5a: case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f:
        txt = (op < 0x58 ? 'push ' : 'pop ') + gname((op & 7) | (B << 3), 8); break;
      case 0x63: { const m = modrm();
        txt = 'movsxd ' + gname(m.regNum, 8) + ',' + (m.mem ? 'dword ptr ' + m.mem : gname(m.rmNum, 4)); break; }
      case 0x68: txt = 'push ' + immW(); break;
      case 0x69: { const m = modrm(); txt = 'imul ' + gname(m.regNum, W) + ',' + rmo(m, W) + ',' + immW(); break; }
      case 0x6a: txt = 'push ' + f8(i8s()); break;
      case 0x6b: { const m = modrm(); txt = 'imul ' + gname(m.regNum, W) + ',' + rmo(m, W) + ',' + f8(i8s()); break; }
      case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75: case 0x76: case 0x77:
      case 0x78: case 0x79: case 0x7a: case 0x7b: case 0x7c: case 0x7d: case 0x7e: case 0x7f:
        rel = i8s(); txt = 'j' + CC[op - 0x70]; break;
      case 0x80: case 0x81: case 0x83: {
        const m = modrm();
        const imm = op === 0x81 ? immW() : f8(i8s());
        txt = ALU[m.regNum & 7] + ' ' + rmo(m, op === 0x80 ? 1 : W) + ',' + imm; break; }
      case 0x84: case 0x85: { const m = modrm(), sz = op === 0x84 ? 1 : W;
        txt = 'test ' + rmo(m, sz) + ',' + gname(m.regNum, sz); break; }
      case 0x86: case 0x87: { const m = modrm(), sz = op === 0x86 ? 1 : W;
        txt = 'xchg ' + ((op & 1) ? gname(m.regNum, sz) + ',' + rmo(m, sz) : rmo(m, sz) + ',' + gname(m.regNum, sz)); break; }
      case 0x88: case 0x89: case 0x8a: case 0x8b: {
        const sz = (op & 1) ? W : 1, m = modrm();
        txt = 'mov ' + ((op & 2) ? gname(m.regNum, sz) + ',' + rmo(m, sz) : rmo(m, sz) + ',' + gname(m.regNum, sz)); break; }
      case 0x8c: { const m = modrm(); txt = 'mov ' + rmo(m, 2) + ',' + SREG[m.regNum & 7]; break; }
      case 0x8d: { const m = modrm(); txt = 'lea ' + gname(m.regNum, W) + ',' + (m.mem || gname(m.rmNum, W)); break; }
      case 0x8e: { const m = modrm(); txt = 'mov ' + SREG[m.regNum & 7] + ',' + rmo(m, 2); break; }
      case 0x8f: { const m = modrm(); txt = 'pop ' + rmo(m, W); break; }
      case 0x90: txt = rex ? 'xchg ' + gname(B << 3, 8) + ',' + gname(B << 3, 8) : 'nop'; break;
      case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
        txt = 'xchg ' + gname(0, W) + ',' + gname((op - 0x90) | (B << 3), W); break;
      case 0x98: txt = W === 8 ? 'cdqe' : W === 2 ? 'cbw' : 'cwde'; break;
      case 0x99: txt = W === 8 ? 'cqo' : W === 2 ? 'cwd' : 'cdq'; break;
      case 0x9c: txt = o16 ? 'pushfw' : 'pushfq'; break;
      case 0x9d: txt = o16 ? 'popfw' : 'popfq'; break;
      case 0x9e: txt = 'sahf'; break;
      case 0x9f: txt = 'lahf'; break;
      case 0xa0: case 0xa1: case 0xa2: case 0xa3: {
        const sz = op < 0xa2 ? 1 : W, alen = rex ? 8 : 4;
        let mofs = 0;
        for (let i = 0; i < alen; i++) mofs += gb() * Math.pow(256, i);
        const acc = sz === 1 ? 'al' : gname(0, sz);
        txt = 'mov ' + ((op & 1) ? '0x' + mofs.toString(16) + ',' + acc : acc + ',0x' + mofs.toString(16)); break; }
      case 0xa4: txt = 'movsb'; break;
      case 0xa5: txt = 'movs' + (W === 8 ? 'q' : W === 2 ? 'w' : 'd'); break;
      case 0xa6: txt = 'cmpsb'; break;
      case 0xa7: txt = 'cmps' + (W === 8 ? 'q' : W === 2 ? 'w' : 'd'); break;
      case 0xa8: txt = 'test al,0x' + hx(gb()); break;
      case 0xa9: txt = 'test ' + gname(0, W) + ',' + immW(); break;
      case 0xaa: txt = 'stosb'; break;
      case 0xab: txt = 'stos' + (W === 8 ? 'q' : W === 2 ? 'w' : 'd'); break;
      case 0xac: txt = 'lodsb'; break;
      case 0xad: txt = 'lods' + (W === 8 ? 'q' : W === 2 ? 'w' : 'd'); break;
      case 0xae: txt = 'scasb'; break;
      case 0xaf: txt = 'scas' + (W === 8 ? 'q' : W === 2 ? 'w' : 'd'); break;
      case 0xb0: case 0xb1: case 0xb2: case 0xb3: case 0xb4: case 0xb5: case 0xb6: case 0xb7:
        txt = 'mov ' + gname((op - 0xb0) | (B << 3), 1) + ',0x' + hx(gb()); break;
      case 0xb8: case 0xb9: case 0xba: case 0xbb: case 0xbc: case 0xbd: case 0xbe: case 0xbf: {
        const rgn = gname((op - 0xb8) | (B << 3), W);
        if (rex & 8) { const lo = d32() >>> 0, hi = d32() >>> 0;
          txt = 'mov ' + rgn + ',0x' + (hi ? hi.toString(16) + hx(lo, 8) : hx(lo, 8)); }
        else txt = 'mov ' + rgn + ',' + immW();
        break; }
      case 0xc0: case 0xc1: { const m = modrm();
        txt = SH[m.regNum & 7] + ' ' + rmo(m, op === 0xc0 ? 1 : W) + ',0x' + hx(gb()); break; }
      case 0xc2: txt = 'ret 0x' + (d16() >>> 0).toString(16); break;
      case 0xc3: txt = 'ret'; break;
      case 0xc4: case 0xc5: txt = '??? (' + hx(op) + ')'; break;   // LES/VEX — в EDK2-сборках не встречается
      case 0xc6: { const m = modrm(); txt = 'mov ' + rmo(m, 1) + ',0x' + hx(gb()); break; }
      case 0xc7: { const m = modrm(); txt = 'mov ' + rmo(m, W) + ',' + immW(); break; }
      case 0xc8: { const z = d16() >>> 0, sp = gb(); txt = 'enter 0x' + z.toString(16) + ',0x' + sp.toString(16); break; }
      case 0xc9: txt = 'leave'; break;
      case 0xcc: txt = 'int3'; break;
      case 0xcd: txt = 'int 0x' + hx(gb()); break;
      case 0xce: txt = 'into'; break;
      case 0xcf: txt = o16 ? 'iret' : 'iretd'; break;
      case 0xd0: case 0xd1: { const m = modrm();
        txt = SH[m.regNum & 7] + ' ' + rmo(m, op === 0xd0 ? 1 : W) + ',1'; break; }
      case 0xd2: case 0xd3: { const m = modrm();
        txt = SH[m.regNum & 7] + ' ' + rmo(m, op === 0xd2 ? 1 : W) + ',cl'; break; }
      case 0xd4: case 0xd5: txt = (op === 0xd4 ? 'aam ' : 'aad ') + '0x' + hx(gb()); break;
      case 0xd6: txt = '??? d6'; break;
      case 0xd7: txt = 'xlat'; break;
      case 0xd8: case 0xd9: case 0xda: case 0xdb: case 0xdc: case 0xdd: case 0xde: case 0xdf: {
        const m = modrm(); txt = 'x87 ' + hx(op) + ' ' + (m.mem || gname(m.rmNum, 4)); break; }
      case 0xe0: case 0xe1: case 0xe2: rel = i8s(); txt = ['loopne', 'loope', 'loop'][op - 0xe0]; break;
      case 0xe3: rel = i8s(); txt = 'jrcxz'; break;
      case 0xe4: txt = 'in al,0x' + hx(gb()); break;
      case 0xe5: txt = 'in ' + (o16 ? 'ax' : 'eax') + ',0x' + hx(gb()); break;
      case 0xe6: txt = 'out 0x' + hx(gb()) + ',' + (o16 ? 'ax' : 'al'); break;
      case 0xe7: txt = 'out 0x' + hx(gb()) + ',' + (o16 ? 'ax' : 'eax'); break;
      case 0xe8: rel = d32(); txt = 'call'; break;
      case 0xe9: rel = d32(); txt = 'jmp'; break;
      case 0xea: { const o32 = d32() >>> 0, sel = d16() >>> 0; txt = 'jmp far 0x' + sel.toString(16) + ':0x' + o32.toString(16); break; }
      case 0xeb: rel = i8s(); txt = 'jmp'; break;
      case 0xec: txt = 'in al,dx'; break;
      case 0xed: txt = 'in ' + (o16 ? 'ax' : 'eax') + ',dx'; break;
      case 0xee: txt = 'out dx,al'; break;
      case 0xef: txt = 'out dx,' + (o16 ? 'ax' : 'eax'); break;
      case 0xf1: txt = 'int1'; break;
      case 0xf4: txt = 'hlt'; break;
      case 0xf5: txt = 'cmc'; break;
      case 0xf6: case 0xf7: {
        const m = modrm(), sz = op === 0xf6 ? 1 : W, r = m.regNum & 7;
        txt = r < 2 ? 'test ' + rmo(m, sz) + ',' + (op === 0xf6 ? '0x' + hx(gb()) : immW())
                    : ['not', 'neg', 'mul', 'imul', 'div', 'idiv'][r - 2] + ' ' + rmo(m, sz);
        break; }
      case 0xf8: txt = 'clc'; break;
      case 0xf9: txt = 'stc'; break;
      case 0xfa: txt = 'cli'; break;
      case 0xfb: txt = 'sti'; break;
      case 0xfc: txt = 'cld'; break;
      case 0xfd: txt = 'std'; break;
      case 0xfe: { const m = modrm(); txt = ['inc', 'dec'][m.regNum & 1] + ' ' + rmo(m, 1); break; }
      case 0xff: {
        const m = modrm(), r = m.regNum & 7;
        const nm = ['inc ', 'dec ', 'call ', 'call far ', 'jmp ', 'jmp far ', 'push ', '???'][r];
        const indirect = (r === 2 || r === 4) && m.mem;
        txt = nm + (indirect ? 'qword ptr ' + m.mem : rmo(m, W)); break; }
      default: txt = '?? 0x' + hx(op);
    }
    if (rel !== null) txt += ' 0x' + (p + rel).toString(16);        // p — уже абсолютный адрес конца инструкции
    if (ripD !== null) txt += '   ; => 0x' + (p + ripD).toString(16);
    if (/^(endbr|movntdq)/.test(txt) && pre.endsWith('rep ')) pre = pre.slice(0, -4);   // f3 — часть кодирования
    let bytes = '';
    for (let i = start; i < p; i++) { const v = rd(i); bytes += (v < 0 ? '??' : hx(v)) + ' '; }
    return { len: p - start, bytes: bytes.trimEnd(), text: (a16 ? 'a16 ' : '') + pre + txt };
  }

  /* строка листа: назад (выровненная цепочка) + вперёд от rip */
  function windowRows(rd, rip) {
    const mk = (addr, d, cur) => ({ addr, a: '0x' + addr.toString(16),
      b: d ? d.bytes : '', t: d ? d.text : '<unreadable>', cur });
    const fwd = [];
    let a = rip;
    while (fwd.length < 14 && a < rip + 96) {
      const d = decode(rd, a);
      fwd.push({ a, d });
      if (!d) break;
      a += d.len;
    }
    let back = null;
    for (let s = Math.max(0, rip - 64); s < rip && !back; s++) {
      const ch = []; let q = s, ok = true;
      while (q < rip) {
        const d = decode(rd, q);
        if (!d || q + d.len > rip || ch.length > 40) { ok = false; break; }
        ch.push({ a: q, d }); q += d.len;
      }
      if (ok && q === rip) back = ch;
    }
    const rows = (back || []).slice(-12).map((r) => mk(r.a, r.d, false));
    const curAt = rows.length;
    for (const r of fwd) rows.push(mk(r.a, r.d, rows.length === curAt));
    return rows;
  }

  global.Dis = {
    decode,
    /* снимок кода вокруг rip: { loc, rows } — для вкладки Registers */
    context(rd, rip, moduleAt) {
      let loc = 'RIP = 0x' + rip.toString(16);
      let mo = null;
      try { mo = moduleAt ? moduleAt(rip) : null; } catch (e) {}
      if (mo) {
        loc += '  ·  ' + (mo.name || '?') +
               (mo.base && rip >= mo.base ? ' + 0x' + (rip - mo.base).toString(16) : '') +
               (mo.entry === rip ? '  (entry point)' : '');
      } else loc += '  ·  module not mapped';
      return { loc, rows: windowRows(rd, rip) };
    }
  };
})(typeof window !== 'undefined' ? window : self);
