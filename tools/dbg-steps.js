'use strict';
/* dbg-steps.js — вызываем подшаги boot() по отдельности с таймингами. */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const root = path.join(__dirname, '..');
const ctx = { console, TextEncoder, TextDecoder, Uint8Array, Uint16Array, Uint32Array, Int8Array, Int16Array, Int32Array,
  ArrayBuffer, DataView, Math, JSON, Set, Map, WeakMap, Error, RangeError, TypeError, BigInt, BigInt64Array,
  BigUint64Array, Float32Array, Float64Array, Infinity, NaN, isNaN, isFinite, parseInt, parseFloat, String,
  Number, Object, Array, Boolean, RegExp, Symbol, Function, Promise };
ctx.__DBG = true;
vm.createContext(ctx);
for (const f of ['js/constants-data.js', 'js/guids.js', 'js/guids-data.js', 'js/lzma.js',
  'js/tiano.js', 'js/fv.js', 'js/memory.js', 'js/pe.js', 'js/x86.js', 'js/pei.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const fd = fs.readFileSync(process.argv[2]);
const eng = new ctx.Pei.PeiEngine({
  fvImage: new ctx.Uint8Array(fd),
  log: (m) => console.log('[log]', m),
  serial: (s) => console.log('[ser]', s)
});
const t0 = Date.now();
const step = (name, fn) => { const t = Date.now(); fn(); console.log(name + ': ' + (Date.now() - t) + ' ms'); };
step('setupMemory', () => eng.setupMemory());
step('initCpu', () => eng.initCpu());
step('buildThunkProtocol', () => eng.buildThunkProtocol());
step('buildThunkPpi', () => eng.buildThunkPpi());
step('buildSecPpiList', () => eng.buildSecPpiList());
step('initMagicPage', () => eng.initMagicPage());
step('buildHandoff', () => eng.buildHandoff());
step('locateSec', () => eng.locateSec());
console.log('sec.entry=0x' + eng.sec.entry.toString(16));
