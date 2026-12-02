'use strict';
/* dbg-assert.js — ловит DebugAssert/DebugPrint в SEC-образе и печатает аргументы.
   usage: node dbg-assert.js <fd> [maxSteps] */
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
const max = Number(process.argv[3] || 60000);
const BASE = 0x102002000n;
const SYM = {
  [0x1020044e4]: 'DebugPrint',
  [0x102004620]: 'DebugVPrint',
  [0x102004650]: 'DebugAssert',
  [0x102004714]: 'DebugAssertEnabled',
  [0x102003dd8]: 'PeiServicesLocatePpi',
  [0x102003f54]: 'CalculateHeaderChecksum',
  [0x102004068]: 'SecFfsFindNextFile',
  [0x102004380]: 'SecFfsFindSectionData',
  [0x102004790]: 'PeCoffLoaderGetEntryPoint',
  [0x102004b1c]: 'CompareGuid'
};
const eng = new ctx.Pei.PeiEngine({ fvImage: new ctx.Uint8Array(fd),
  log: (m) => console.log('[log] ' + m), serial: (s) => console.log('[ser] ' + s) });
eng.boot();
const mem = eng.mem, cpu = eng.cpu;
const cstr = (addr) => {
  if (!addr || addr > 0x2000000000n) return '<bad 0x' + addr.toString(16) + '>';
  let s = '';
  for (let i = 0; i < 256; i++) {
    let c;
    try { c = mem.readU8(Number(addr) + i); } catch (e) { return s + '<fault>'; }
    if (!c) break;
    s += String.fromCharCode(c);
  }
  return s;
};
// Хук: логируем входы в известные функции SEC
const calls = [];
cpu.hooks.exec = (rip, c) => {
  const a = Number(rip);
  if (SYM[a] !== undefined) {
    calls.push(SYM[a]);
    if (calls.length > 400) calls.shift();
    if (SYM[a] === 'DebugAssert') {
      console.log('### DebugAssert: file="' + cstr(c.rcx) + '" line=' + c.rdx + ' expr="' + cstr(c.r8) + '"');
      let st = c.rsp;
      for (let i = 0; i < 12; i++) {
        try {
          const v = mem.readU64(Number(st) + i * 8);
          const s = cstr(v);
          console.log('   stk[' + i + '] = 0x' + v.toString(16) + (s && s.length > 2 && s.length < 80 && /^[\x20-\x7e]+$/.test(s) ? '  "' + s + '"' : ''));
        } catch (e) { /* skip */ }
      }
    } else if (SYM[a] === 'DebugPrint') {
      console.log('### DebugPrint lvl=0x' + c.rcx.toString(16) + ' fmt="' + cstr(c.rdx) + '"');
    } else if (SYM[a] === 'PeiServicesLocatePpi') {
      let gn = '?';
      try {
        if (c.rdx && c.rdx < 0x2000000000n) gn = ctx.guidName(ctx.guidFromBytes(mem.readBytes(Number(c.rdx), 16)));
      } catch (e) { gn = '<fault>'; }
      console.log('### LocatePpi guidPtr=0x' + c.rcx.toString(16) + ' -> ' + gn);
    }
  }
  return false;
};
const r = eng.run(max);
console.log('run:', JSON.stringify({ reason: r.reason, rip: r.rip && r.rip.toString(16) }));
// хвост трассы вызовов
console.log('--- last calls: ' + calls.slice(-30).join(' > '));
