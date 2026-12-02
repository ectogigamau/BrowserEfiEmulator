'use strict';
/* dbg-sec.js — заголовок/секции PE-образа SEC из FD + сравнение байтов
   файл-смещение vs гостевая память (XIP-предположение raw == virtual). */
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
const BASE = 0x102000000;
const OFF = 0x2000;         // Смещение PE-заголовка SEC внутри FD
const u16 = (o) => fd[o] | (fd[o + 1] << 8);
const u32 = (o) => (fd[o] | (fd[o + 1] << 8) | (fd[o + 2] << 16) | (fd[o + 3] << 24)) >>> 0;

console.log('sig at 0x' + OFF.toString(16) + ':', Buffer.from(fd.subarray(OFF, OFF + 8)).toString('hex'));
const lfanew = u32(OFF + 0x3c);
console.log('e_lfanew =', '0x' + lfanew.toString(16));
const coff = OFF + lfanew;
console.log('PE sig:', Buffer.from(fd.subarray(coff, coff + 4)).toString('hex'),
  ' machine=0x' + u16(coff + 4).toString(16),
  ' nSec=' + u16(coff + 6),
  ' optSize=' + u16(coff + 16),
  ' chars=0x' + u16(coff + 22).toString(16));
const opt = coff + 24;
console.log(' magic=0x' + u16(opt).toString(16),
  ' sizeOfImage=0x' + u32(opt + 56).toString(16),
  ' sizeOfHeaders=0x' + u32(opt + 60).toString(16),
  ' addrBase=0x' + u32(opt + 24).toString(16) + u32(opt + 28).toString(16),
  ' entry=0x' + u32(opt + 40).toString(16),
  ' sectAlign=0x' + u32(opt + 32).toString(16),
  ' fileAlign=0x' + u32(opt + 36).toString(16));
const nSec = u16(coff + 6);
const sec = opt + u16(coff + 16);
for (let i = 0; i < nSec; i++) {
  const s = sec + i * 40;
  const name = Buffer.from(fd.subarray(s, s + 8)).toString('ascii').replace(/\0/g, '');
  console.log(' [' + i + '] ' + name.padEnd(9),
    ' vsize=0x' + u32(s + 8).toString(16).padStart(6),
    ' va=0x' + u32(s + 12).toString(16).padStart(6),
    ' rawSize=0x' + u32(s + 16).toString(16).padStart(6),
    ' rawPtr=0x' + u32(s + 20).toString(16).padStart(6),
    ' chars=0x' + u32(s + 36).toString(16));
}
/* сравнение: файл[OFF + x] против файла[OFF + rawPtr + (x - va)] для .text */
const target = Number(process.argv[3] || 0x2960);   // RVA внутри образа SEC
console.log('--- RVA 0x' + target.toString(16) + ' (guest 0x' + (0x102002000 + target).toString(16) + ')');
console.log('file[OFF+rva]     :', Buffer.from(fd.subarray(OFF + target, OFF + target + 32)).toString('hex'));
for (let i = 0; i < nSec; i++) {
  const s = sec + i * 40;
  const va = u32(s + 12), raw = u32(s + 20), vs = u32(s + 8);
  if (target >= va && target < va + Math.max(vs, u32(s + 16))) {
    const name = Buffer.from(fd.subarray(s, s + 8)).toString('ascii').replace(/\0/g, '');
    console.log(' section ' + name + ' -> file[OFF+rawPtr+delta] =',
      Buffer.from(fd.subarray(OFF + raw + (target - va), OFF + raw + (target - va) + 32)).toString('hex'));
    console.log(' delta rawPtr-va = 0x' + (raw - va).toString(16));
  }
}
