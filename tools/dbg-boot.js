'use strict';
/* dbg-boot.js — конструктор+boot без выполнения; потом шаги по N инструкций. */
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
console.log('scripts loaded');
const fd = fs.readFileSync(process.argv[2]);
console.log('fd read', fd.length);
const eng = new ctx.Pei.PeiEngine({
  fvImage: new ctx.Uint8Array(fd),
  log: (m) => console.log('[log]', m),
  serial: (s) => console.log('[ser]', s)
});
console.log('constructed');
eng.boot();
console.log('booted: sec.entry=0x' + eng.sec.entry.toString(16),
  'handoff=0x' + eng.handoff.toString(16), 'ppiList=0x' + eng.secPpiList.toString(16),
  'thunkPpi=0x' + eng.thunkPpi.toString(16), 'thunkProto=0x' + eng.thunkProto.toString(16));
if (steps > 0) {
  const r = eng.run(steps);
  console.log('run:', JSON.stringify({ reason: r.reason, rip: r.rip && r.rip.toString(16), total: r.total }));
  console.log('serial lines:', (eng.serialLines || []).length);
  for (const l of (eng.serialLines || []).slice(0, 40)) console.log('  |', l);
  for (const t of eng.traps.slice(0, 10)) console.log('  trap', t.rip, t.kind, t.text);
}
