'use strict';
/* dbg-ppi.js — дамп EFI_PEI_PPI_DESCRIPTOR[] хоста до/после шага SEC. */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const root = path.join(__dirname, '..');
const steps = Number(process.argv[3] || 0);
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
const mem = eng.mem;
const hex = (n, w) => '0x' + n.toString(16).padStart(w || 1, '0');
const bytes = (a, l) => Array.from(mem.readBytes(a, l)).map((b) => b.toString(16).padStart(2, '0')).join(' ');

console.log('secPpiList =', hex(eng.secPpiList), ' thunkPpi =', hex(eng.thunkPpi));
for (let i = 0; i < 3; i++) {
  const d = eng.secPpiList + i * 0x18;
  const g = mem.readPtr(d + 8);
  console.log('desc[' + i + '] @' + hex(d) +
    ' flags=' + hex(mem.readU64(d)) +
    ' guid=' + hex(g) + (g ? ' [' + bytes(g, 16) + ']' : '') +
    ' ppi=' + hex(mem.readPtr(d + 0x10)));
}
console.log('raw @list:', bytes(eng.secPpiList, 0x80));

if (steps > 0) {
  const r = eng.run(steps);
  console.log('run:', JSON.stringify({ reason: r.reason, rip: r.rip && r.rip.toString(16), total: r.total }));
  console.log('after: raw @list:', bytes(eng.secPpiList, 0x80));
  console.log('serial:', (eng.serialLines || []).length, 'lines');
  for (const l of (eng.serialLines || []).slice(0, 20)) console.log('  |', l);
}
