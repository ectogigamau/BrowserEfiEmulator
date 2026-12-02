'use strict';
/* dbg-loop.js — потачная трасса ТЕЛА SecFfsFindNextFile (0x102004068..0x102004380)
 * во время ПЕРВОГО вызова, + значения аргументов/возврата GFS/CKS.
 * usage: node dbg-loop.js <fd.fd> [maxLog] */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const root = path.join(__dirname, '..');
const ctx = { console, TextEncoder, TextDecoder, Uint8Array, Uint16Array, Uint32Array, Int8Array, Int16Array, Int32Array,
  ArrayBuffer, DataView, Math, JSON, Set, Map, WeakMap, Error, RangeError, TypeError, BigInt, BigInt64Array,
  BigUint64Array, Float32Array, Float64Array, Infinity, NaN, isNaN, isFinite, parseInt, parseFloat, String,
  Number, Object, Array, Boolean, RegExp, Symbol, Function, Promise };
vm.createContext(ctx);
for (const f of ['js/constants-data.js', 'js/guids.js', 'js/guids-data.js', 'js/lzma.js',
  'js/tiano.js', 'js/fv.js', 'js/memory.js', 'js/pe.js', 'js/x86.js', 'js/pei.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const fd = fs.readFileSync(process.argv[2]);
const eng = new ctx.Pei.PeiEngine({ fvImage: new ctx.Uint8Array(fd), log: () => {}, serial: () => {} });
eng.boot();
const mem = eng.mem, cpu = eng.cpu;

const FIND = 0x102004068, FIND_END = 0x102004380;
const GFS = 0x102003ef8, CKS = 0x102003f54;
const MAXLOG = parseInt(process.argv[3] || '600', 10);
let phase = 0;          // 0=до FIND, 1=первый вызов FIND, 2=готово
let n = 0;
const log = [];
const h = (v) => '0x' + (typeof v === 'bigint' ? v : BigInt(v)).toString(16);
const hexb = (a, len) => { let s = ''; try { for (let i = 0; i < len; i++) s += mem.readU8(a + i).toString(16).padStart(2, '0'); } catch (e) { s += '!'; } return s; };
// логирование GFS/CKS: аргументы на входе, rax на ret
let watchRet = null;    // {addr, label} — когда rip==addr, залогами rax
const retHooks = new Map();

cpu.hooks.exec = function (rip0, c) {
  const rip = Number(rip0);
  if (phase === 2) return false;
  if (retHooks.has(rip)) {
    const lbl = retHooks.get(rip); retHooks.delete(rip);
    log.push('  >> RET ' + lbl + ' rax=' + h(c.rax) + ' al=0x' + (c.rax & 0xffn).toString(16));
  }
  if (phase === 0 && rip === FIND) {
    phase = 1;
    log.push('== FIND enter: type=0x' + (c.rcx & 0xffn).toString(16) + ' fv=' + h(c.rdx) + ' &fh=' + h(c.r8) +
      ' *fh=' + h(mem.readPtr(Number(c.r8))));
    retHooks.set(Number(mem.readU64(Number(c.rsp))), 'FIND');
  }
  if (phase === 1) {
    if (rip === GFS) {
      const hdr = Number(c.rdx);
      log.push('  > GFS hdr=' + h(hdr) + ' st=0x' + mem.readU8(hdr + 0x17).toString(16));
      retHooks.set(Number(mem.readU64(Number(c.rsp))), 'GFS');
      return false;
    }
    if (rip === CKS) {
      const hdr = Number(c.rcx);
      log.push('  > CKS hdr=' + h(hdr) + ' bytes=[' + hexb(hdr, 24) + ']');
      retHooks.set(Number(mem.readU64(Number(c.rsp))), 'CKS');
      return false;
    }
    if (rip >= FIND && rip < FIND_END) {
      if (n < MAXLOG) {
        n++;
        log.push(h(rip) + ' [' + hexb(rip, 8) + '] ax=' + h(c.rax & 0xffffffffn) + ' cx=' + h(c.rcx & 0xffffffffn) +
          ' dx=' + h(c.rdx & 0xffffffffn) + ' r8=' + h(c.r8 & 0xffffffffn) + ' r9=' + h(c.r9 & 0xffffffffn) +
          ' sp=' + h(c.rsp) + ' zf=' + c.flags.zf + ' cf=' + c.flags.cf);
      } else return 'trace-cap';
    }
  }
  return false;
};
const r = eng.run(3000000);
fs.writeFileSync(path.join(root, '..', 'temp', 'dbg-loop.txt'),
  'stop=' + r.reason + ' instr=' + r.total + '\n' + log.join('\n') + '\n', 'utf8');
console.log('stop=' + r.reason + ' instr=' + r.total + ' logged=' + log.length);
