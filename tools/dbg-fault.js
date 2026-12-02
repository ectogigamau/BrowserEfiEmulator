'use strict';
/* dbg-fault.js — гоняем доGuestFault/лимита; дамп кольца последних N инстр. с регистрами. */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const root = path.join(__dirname, '..');
const N = Number(process.argv[3] || 2000000);
const M = Number(process.argv[4] || 200);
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
const eng = new ctx.Pei.PeiEngine({
  fvImage: new ctx.Uint8Array(fd),
  log: (m) => console.log('[log] ' + m),
  serial: (s) => console.log('[ser] ' + s),
});
eng.boot();
const cpu = eng.cpu;
const ring = [];
cpu.hooks.exec = (rip, c) => {
  const b = eng.mem.readBytes(Number(rip), 12);
  ring.push('0x' + rip.toString(16) + ': ' + Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join(' ') +
    '  rsp=0x' + (c.rsp & 0xffffffffffffffffn).toString(16) +
    ' rax=0x' + (c.rax & 0xffffffffffffffffn).toString(16) +
    ' rcx=0x' + (c.rcx & 0xffffffffffffffffn).toString(16) +
    ' rdx=0x' + (c.rdx & 0xffffffffffffffffn).toString(16) +
    ' r8=0x' + (c.r8 & 0xffffffffffffffffn).toString(16));
  if (ring.length > M) ring.shift();
  return false;
};
let err = null;
try { eng.run(N); } catch (e) { err = e; }
const out = [];
if (err) out.push('ERROR: ' + err.message + (err.info ? ' info=' + JSON.stringify({ addr: '0x' + BigInt(err.info.addr).toString(16), write: err.info.write }) : '') +
  (err.instrRip !== undefined ? ' rip=0x' + BigInt(err.instrRip).toString(16) : ''));
if (eng.traps.length) out.push('traps: ' + JSON.stringify(eng.traps.slice(0, 5)));
out.push('--- last ' + ring.length + ' instructions ---');
out.push(...ring);
fs.writeFileSync(path.join(root, '..', 'temp', 'dbg-fault.txt'), out.join('\n'), 'utf8');
console.log('wrote temp/dbg-fault.txt lines=' + out.length);
