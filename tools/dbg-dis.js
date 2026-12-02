'use strict';
/* dbg-dis.js — линейный дизассемблер участка FD/гостевой памяти.
   usage: node dbg-dis.js <fd> <rva|addr> [len] [--base=0x102002000] [--file] */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const root = path.join(__dirname, '..');
const args = process.argv.slice(2).filter((a) => !a.startsWith('--'));
const flags = process.argv.slice(2).filter((a) => a.startsWith('--'));
const useFile = flags.includes('--file');
const baseArg = flags.find((a) => a.startsWith('--base='));
const base = baseArg ? Number(BigInt(baseArg.slice(7))) : 0x102002000;
const start = Number(BigInt(args[1] || '0x2960'));
const len = Number(BigInt(args[2] || '0x40'));
const fd = fs.readFileSync(args[0]);

let get;
if (useFile) {
  get = (addr) => fd[addr];      // args[1] = файловое смещение
} else {
  const ctx = { console, TextEncoder, TextDecoder, Uint8Array, Uint16Array, Uint32Array, Int8Array, Int16Array, Int32Array,
    ArrayBuffer, DataView, Math, JSON, Set, Map, WeakMap, Error, RangeError, TypeError, BigInt, BigInt64Array,
    BigUint64Array, Float32Array, Float64Array, Infinity, NaN, isNaN, isFinite, parseInt, parseFloat, String,
    Number, Object, Array, Boolean, RegExp, Symbol, Function, Promise };
  vm.createContext(ctx);
  for (const f of ['js/constants-data.js', 'js/guids.js', 'js/guids-data.js', 'js/lzma.js',
    'js/tiano.js', 'js/fv.js', 'js/memory.js', 'js/pe.js', 'js/x86.js', 'js/gop.js', 'js/pei.js']) {
    vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
  }
  const eng = new ctx.Pei.PeiEngine({ fvImage: new ctx.Uint8Array(fd), log: () => {}, serial: () => {} });
  eng.boot();
  get = (addr) => eng.mem.readU8(base + addr);
}

const hex = (n, w) => n.toString(16).padStart(w || 2, '0');
let p = start;
const end = start + len;
while (p < end) {
  const here = p;
  let rip = p; // для RIP-relative: база = после disp32
  let o = 0;
  const b = () => get(p + o);
  const d8 = () => { const v = get(p + o); o++; return v; };
  const d16 = () => { const v = get(p + o) | (get(p + o + 1) << 8); o += 2; return v; };
  const d32 = () => { const v = (get(p + o) | (get(p + o + 1) << 8) | (get(p + o + 2) << 16) | (get(p + o + 3) << 24)); o += 4; return v; };
  const segs = { 0x26: 'es', 0x2e: 'cs', 0x36: 'ss', 0x3e: 'ds', 0x64: 'fs', 0x65: 'gs' };
  let rex = 0, rep = '', legacy = '';
  for (;;) {
    const c = b();
    if (c >= 0x40 && c <= 0x4f) { rex = c; d8(); continue; }
    if (c === 0x66) { legacy = 'o16'; d8(); continue; }
    if (c === 0xf0 || c === 0xf2 || c === 0xf3) { rep = c === 0xf0 ? 'lock ' : (c === 0xf3 ? 'rep ' : 'repne '); d8(); continue; }
    if (segs[c]) { legacy = segs[c]; d8(); continue; }
    break;
  }
  const op = d8();
  const r = (rex >> 2) & 1, x = (rex >> 1) & 1, rb = rex & 1;
  const R8 = ['r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15'];
  const g64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15'];
  const g32 = ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d'];
  const sz = rex ? 64 : (legacy === 'o16' ? 16 : 32);
  const gs = (i) => (sz === 64 ? g64[i] : g32[i]);
  function modrm() {
    const m = d8();
    const md = m >> 6, reg = (m >> 3) & 7, rm = m & 7;
    const regS = gs((r << 3) | reg);
    let mem = null;
    if (md === 3) return { text: gs((rb << 3) | rm), reg: regS, regnum: (r << 3) | reg, ripRel: false };
    let base_ = '';
    let disp = '';
    const bb = rb ? 8 + rm : rm;
    if (md === 0 && (rm & 7) === 4) { // SIB
      const sib = d8();
      const ss = (sib >> 6) & 3, idx = (sib >> 3) & 7, bs = sib & 7;
      const bas = rb ? 8 + bs : bs;
      let s = (bs === 5 && md === 0) ? '[rip' : '[' + gs(bas);
      if (idx !== 4) s += '+' + gs(x ? 8 + idx : idx) + (ss ? '*' + (1 << ss) : '');
      if (md === 1) disp = ' + 0x' + (d8() << 24 >> 24).toString(16);
      else if (md === 2 || (bs === 5 && md === 0)) disp = ' + 0x' + (d32() >>> 0).toString(16);
      mem = s + disp + ']';
      return { text: mem, reg: regS, regnum: (r << 3) | reg, ripRel: s.indexOf('[rip') === 0 };
    }
    if (md === 0 && (rm & 7) === 5) {
      const d = d32() >>> 0;
      mem = '[rip + 0x' + d.toString(16) + ']';
      return { text: mem, reg: regS, regnum: (r << 3) | reg, ripRel: true, target: (p + d) };
    }
    base_ = gs(bb);
    if (md === 1) disp = ' + 0x' + (d8() << 24 >> 24).toString(16);
    else if (md === 2) disp = ' + 0x' + (d32() >>> 0).toString(16);
    if ((bb & 7) === 4) base_ = gs(4) + (bb >= 8 ? '' : '');
    mem = '[' + base_ + disp + ']';
    return { text: mem, reg: regS, regnum: (r << 3) | reg, ripRel: false };
  }
  let txt = '';
  const ALU = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'];
  switch (op) {
    case 0xcc: txt = 'int3'; break;
    case 0x90: txt = rex ? 'xchg ' + gs(8) + ',' + gs(8) : 'nop'; break;
    case 0xc3: txt = 'ret'; break;
    case 0xcb: txt = 'retf'; break;
    case 0xe8: { const d = d32(); txt = 'call 0x' + ((here + o + d) >>> 0).toString(16) + '  [' + ((base + p + d) >>> 0).toString(16) + ']'; break; }
    case 0xe9: { const d = d32(); txt = 'jmp 0x' + ((here + o + d) >>> 0).toString(16); break; }
    case 0xeb: { const d = d8() << 24 >> 24; txt = 'jmp 0x' + ((here + o + d) >>> 0).toString(16); break; }
    case 0x74: case 0x75: case 0x72: case 0x73: case 0x74: case 0x70: case 0x71: case 0x76: case 0x77:
    case 0x78: case 0x79: case 0x7a: case 0x7b: case 0x7c: case 0x7d: case 0x7e: case 0x7f: {
      const d = d8() << 24 >> 24; const names = { 0x70: 'jo', 0x71: 'jno', 0x72: 'jb', 0x73: 'jae', 0x74: 'je', 0x75: 'jne', 0x76: 'jbe', 0x77: 'ja', 0x78: 'js', 0x79: 'jns', 0x7a: 'jp', 0x7b: 'jnp', 0x7c: 'jl', 0x7d: 'jge', 0x7e: 'jle', 0x7f: 'jg' };
      txt = names[op] + ' 0x' + ((here + o + d) >>> 0).toString(16); break;
    }
    case 0x0f: {
      const o2 = d8();
      if (o2 >= 0x80 && o2 <= 0x8f) { const d = d32(); const nm = ['jo', 'jno', 'jb', 'jae', 'je', 'jne', 'jbe', 'ja', 'js', 'jns', 'jp', 'jnp', 'jl', 'jge', 'jle', 'jg'][o2 - 0x80]; txt = nm + ' 0x' + ((here + o + d) >>> 0).toString(16); break; }
      const two = { 0xb6: 'movzx', 0xb7: 'movzx', 0xbe: 'movsx', 0xbf: 'movsx', 0xaf: 'imul', 0xa3: 'bt', 0xab: 'bts', 0xb3: 'btr', 0xbb: 'btc', 0xbc: 'bsf', 0xbd: 'bsr', 0xb0: 'cmpxchg', 0xc1: 'xadd', 0xa4: 'shld', 0xac: 'shrd', 0x31: 'rdtsc', 0x05: 'syscall', 0x0d: 'syscall', 0x0e: 'femms', 0x30: 'wrmsr', 0x32: 'rdmsr', 0x06: 'clts', 0x08: 'invd', 0x09: 'wbinvd' };
      if (two[o2]) { const m = modrm(); txt = two[o2] + ' ' + (m.reg + ',' + m.text); break; }
      if (o2 === 0x1f) { modrm(); txt = 'nop (multi)'; break; }
      txt = '0f ' + hex(o2); modrm(); break;
    }
    case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
    case 0x58: case 0x59: case 0x5a: case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f:
      txt = (op < 0x58 ? 'push ' : 'pop ') + gs(((op < 0x58 ? op - 0x50 : op - 0x58) | (rb << 3))); break;
    case 0xff: { const m = modrm(); txt = (['inc', 'dec', 'call ', 'call far ', 'jmp ', 'jmp far ', 'push ', '?'][m.regnum & 7] || '?') + m.text; break; }
    case 0x89: case 0x8b: case 0x87: case 0x85: case 0x31: case 0x33: case 0x03: case 0x0b:
    case 0x13: case 0x1b: case 0x23: case 0x2b: case 0x3b: case 0x39: {
      const nm = { 0x89: 'mov', 0x8b: 'mov', 0x87: 'xchg', 0x85: 'test', 0x31: 'xor', 0x33: 'xor', 0x03: 'add', 0x0b: 'or', 0x13: 'adc', 0x1b: 'sbb', 0x23: 'and', 0x2b: 'sub', 0x3b: 'cmp', 0x39: 'cmp' }[op];
      const m = modrm();
      txt = nm + ' ' + ((op === 0x8b || op === 0x33 || op === 0x03 || op === 0x0b || op === 0x1b || op === 0x2b || op === 0x3b) ? m.reg + ',' + m.text : m.text + ',' + m.reg);
      break;
    }
    case 0x83: case 0x81: case 0xc7: {
      const m = modrm();
      const imm = op === 0x83 ? '0x' + ((d8() << 24 >> 24) >>> 0).toString(16) : '0x' + (d32() >>> 0).toString(16);
      const nm = op === 0xc7 ? 'mov' : ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp'][m.regnum & 7];
      txt = nm + ' ' + m.text + ',' + imm;
      break;
    }
    case 0xb8: case 0xb9: case 0xba: case 0xbb: case 0xbc: case 0xbd: case 0xbe: case 0xbf: {
      const imm = rex ? '0x' + (d32() >>> 0).toString(16) + ':imm32' : '0x' + (d32() >>> 0).toString(16);
      txt = 'mov ' + gs((rb << 3) | (op - 0xb8)) + ',' + imm; break;
    }
    case 0x63: { const m = modrm(); txt = 'movsxd ' + m.reg + ',' + m.text; break; }
    case 0xc6: { modrm(); d8(); txt = hex(op) + ' imm8'; break; }
    case 0xcd: { const v = d8(); txt = 'int 0x' + v.toString(16); break; }
    case 0xc9: txt = 'leave'; break;
    case 0xf4: txt = 'hlt'; break;
    case 0xf5: txt = 'cmc'; break;
    case 0xfc: txt = 'cld'; break;
    case 0xfd: txt = 'std'; break;
    case 0x9c: txt = 'pushfq'; break;
    case 0x9d: txt = 'popfq'; break;
    case 0xd7: case 0x2d: txt = 'op' + hex(op); break;
    default: txt = hex(op);
      try { const m = modrm(); txt = hex(op) + ' ' + m.reg + ',' + m.text; } catch (e) { txt = '???'; }
  }
  const bytes = [];
  for (let i = 0; i < o; i++) bytes.push(hex(get(here + i)));
  console.log(hex(here, 6) + '  ' + bytes.join(' ').padEnd(30) + rep + txt);
  if (op === 0xff) { /* noop */ }
  p = here + Math.max(o, 1);
}
