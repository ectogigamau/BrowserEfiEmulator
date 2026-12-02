'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const root = path.join(__dirname, '..');
const ctx = { console, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView, Math, JSON, Set, Map, Error, BigInt, BigInt64Array, BigUint64Array, Int32Array, Float32Array, Float64Array, Infinity };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(root, 'js/memory.js'), 'utf8'), ctx, { filename: 'memory.js' });
const M = new (vm.runInContext('Memory', ctx))();
const fd = fs.readFileSync(process.argv[2]);
console.log('file[0..0x20]:', Buffer.from(fd.subarray(0, 0x20)).toString('hex'));
const BASE = 0x102000000;
M.writeBytes(BASE, fd);
for (const off of [0x0, 0x8, 0x10, 0x18, 0x20, 0x28]) {
  const a = BASE + off;
  console.log('off 0x' + off.toString(16),
    'readU64=' + M.readU64(a).toString(16),
    'file=' + Buffer.from(fd.subarray(off, off + 8)).toString('hex'));
}
console.log('readBytes(BASE,16):', Array.from(M.readBytes(BASE, 16)).map((b) => b.toString(16).padStart(2, '0')).join(' '));
