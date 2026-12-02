'use strict';
/* dbg-loc.js — трассирует PeiServices/PeiCore LocatePpi в госте; трасса -> temp/dbg-loc.txt.
   usage: node dbg-loc.js <fd> [--lo=0x102003dd8] [--hi=0x102003f00] [--max=500] */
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
const A = (n, d) => { const a = process.argv.find((s) => s.startsWith('--' + n + '=')); return a ? Number(BigInt(a.split('=')[1])) : d; };
const LO = A('lo', 0x102003dd8), HI = A('hi', 0x102003f00), MAX = A('max', 600);
const out = [];
const say = (s) => { out.push(s); if (out.length <= 6) console.log(s); };

const eng = new ctx.Pei.PeiEngine({ fvImage: new ctx.Uint8Array(fd), log: () => {}, serial: () => {} });
eng.boot();
const mem = eng.mem, cpu = eng.cpu;
const hex = (a, n) => { let s = ''; for (let i = 0; i < n; i++) s += mem.readU8(a + i).toString(16).padStart(2, '0') + (i === 3 || i === 5 || i === 7 || i === 9 ? '|' : ''); return s; };
const G = (v) => { try { return '0x' + (typeof v === 'bigint' ? v : BigInt(v)).toString(16); } catch (e) { return '?'; } };

say('handoff R9=' + G(cpu.regs.r9));
say('PeiServicesTablePtr @magic+0 = ' + G(mem.readPtr(0x1013000000)));
const svc = Number(mem.readPtr(0x1013000000));
if (svc) {
  for (const off of [0x30, 0x38]) say('  svc+' + off.toString(16) + ' = ' + G(mem.readPtr(svc + off)));
}
const hp = Number(mem.readPtr(0x1013000008));
say('handoffPtr @magic+8 = ' + G(hp));
if (hp) say('  handoff.PpiList(+0x48) = ' + G(mem.readPtr(hp + 0x48)));

let n = 0;
let calls = 0;
cpu.hooks.exec = function (rip, c) {
  if (rip >= LO && rip < HI) {
    if (n++ < MAX) {
      const d = c.disas(rip, 1)[0];
      let extra = '';
      if (rip === LO) {
        calls++;
        extra = '  [CALL#' + calls + ' guidPtr=' + G(c.regs.rdx) + ' guid=' + hex(Number(c.regs.rdx), 16) + ']';
      }
      if (rip === 0x102003df0) extra = '  [svc=' + G(c.regs.r9) + ' PpiList@svc+0x38=' + (c.regs.r9 ? G(mem.readPtr(Number(c.regs.r9) + 0x38)) : '?') + ']';
      if (rip === 0x102003e0c) extra = '  [PpiList=' + G(c.regs.r8) + ']';
      if (rip === 0x102003e1a) extra = '  [desc=' + G(c.regs.r8) + ' Flags=' + G(mem.readPtr(Number(c.regs.r8))) + ' guidP=' + G(mem.readPtr(Number(c.regs.r8) + 8)) + ']';
      if (rip === 0x102003e30) extra = '  [desc.flags=' + G(c.regs.rcx) + ']';
      if (rip === 0x102003e50) extra = '  [desc.guidP=' + G(c.regs.r10) + ' bytes=' + hex(Number(c.regs.r10), 16) + ']';
      if (rip >= 0x102003e90 && rip <= 0x102003f00) extra = '  [rax=' + G(c.regs.rax) + ' rcx=' + G(c.regs.rcx) + ' rdx=' + G(c.regs.rdx) + ' r8=' + G(c.regs.r8) + ']';
      say('0x' + rip.toString(16) + '  ' + (d ? d.text : '?') + extra);
    }
  }
  return false;
};
const r = eng.cpu.run(400000);
say('STOP ' + r.reason + ' instr=' + r.count);
fs.writeFileSync(path.join(root, '..', 'temp', 'dbg-loc.txt'), out.join('\n'), 'utf8');
console.log('traced ' + n + ' insns -> temp/dbg-loc.txt (calls=' + calls + ')');
