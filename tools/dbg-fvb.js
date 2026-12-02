'use strict';
/* dbg-fvb.js — печатает EFI_SEC_PEI_HAND_OFF из гостевой памяти и делает
   независимый FFS-скан FV (как SecFfsFindNextFile) прямо из guest memory. */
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
const mem = eng.mem;
const HAND = eng.handoff;
console.log('handoff guest addr = 0x' + HAND.toString(16));
console.log('  +00 DataSize                 = 0x' + mem.readU16(HAND).toString(16));
const fields = ['BootFirmwareVolumeBase', 'BootFirmwareVolumeSize', 'TemporaryRamBase',
  'TemporaryRamSize', 'PeiTemporaryRamBase', 'PeiTemporaryRamSize', 'StackBase', 'StackSize'];
for (let i = 0; i < fields.length; i++) {
  const v = mem.readU64(HAND + 8 + i * 8);
  console.log('  +' + (8 + i * 8).toString(16).padStart(2, '0') + ' ' + fields[i].padEnd(24) + ' = 0x' + v.toString(16));
}
const FVB = Number(mem.readU64(HAND + 8));
console.log('FV base = 0x' + FVB.toString(16));
console.log('  hdr bytes:', Buffer.from(mem.readBytes(FVB, 0x48)).toString('hex'));
const fvLen = Number(mem.readU64(FVB + 0x20) & 0xffffffffffffffn);
const hdrLen = mem.readU16(FVB + 0x30);
const attrs = mem.readU32(FVB + 0x2c);
console.log('  FvLength=0x' + fvLen.toString(16) + ' HeaderLength=0x' + hdrLen.toString(16) +
  ' Attr=0x' + attrs.toString(16) + ' ErasePolarity=' + ((attrs & 0x800) ? 1 : 0));
console.log('  sig:', String.fromCharCode(...mem.readBytes(FVB + 0x28, 4)));
// скан FFS в точности как SecFfsFindNextFile
const occ = (len) => (((len + 7) >> 3) << 3);
const ffsSize = (h) => { const a = mem.readU8(h + 20), b = mem.readU8(h + 21), c = mem.readU8(h + 22); return a | (b << 8) | (c << 16); };
function getFileState(pol, h) {
  let st = mem.readU8(h + 23);
  if (pol) st = (~st) & 0xff;
  let hi = 0x80;
  while (hi !== 0 && (hi & st) === 0) hi >>= 1;
  return hi;
}
function calcSum(h) {
  let sum = 0;
  for (let i = 0; i < 24; i++) sum = (sum + mem.readU8(h + i)) & 0xff;
  sum = (sum - mem.readU8(h + 23)) & 0xff;   // State
  sum = (sum - mem.readU8(h + 16)) & 0xff;   // IntegrityCheck.File.Checksum
  return sum;
}
const STATE = { 0x01: 'HDR_CONSTRUCTION', 0x02: 'HDR_VALID', 0x04: 'DATA_VALID', 0x08: 'MARKED_FOR_UPDATE', 0x10: 'DELETED', 0x20: 'HDR_INVALID' };
let off = hdrLen, count = 0, found = [];
const pol = (attrs & 0x800) ? 1 : 0;
while (off < fvLen - 24 && count < 200) {
  const h = FVB + off;
  const st = getFileState(pol, h);
  count++;
  const type = mem.readU8(h + 18);
  if (st === 0x04 || st === 0x08) {           // DATA_VALID / MARKED_FOR_UPDATE
    const cs = calcSum(h);
    const len = ffsSize(h);
    if (cs !== 0) { console.log('  off=0x' + off.toString(16) + ' checksum FAIL (sum=0x' + cs.toString(16) + ') -> NOT_FOUND'); break; }
    if (type === 0x05) found.push('PEI_CORE @0x' + (FVB + off).toString(16));
    if (count < 40) console.log('  file @0x' + (FVB + off).toString(16) + ' type=0x' + type.toString(16) +
      ' state=' + (STATE[st] || ('0x' + st.toString(16))) + ' len=0x' + len.toString(16) +
      ' guid=' + ctx.guidFromBytes(mem.readBytes(h, 16)));
    off += occ(len);
  } else if (st === 0x20) {                   // HEADER_INVALID
    off += 24;
  } else if (st === 0x10) {                   // DELETED
    off += occ(ffsSize(h));
  } else {
    console.log('  off=0x' + off.toString(16) + ' state=' + (STATE[st] || ('0x' + st.toString(16))) + ' -> default -> NOT_FOUND');
    break;
  }
}
console.log('scanned ' + count + ' entries; PEI_CORE: ' + (found.join(',') || 'NOT FOUND'));
// сравнение guest memory с файлом FD
console.log('--- guest mem vs file ---');
for (const off of [0x0, 0x48, 0x1000, 0x2000, 0x10000, 0x100000, 0x400000, 0xc10000, 0xc80000]) {
  const g = Buffer.from(mem.readBytes(FVB + off, 32));
  const f = Buffer.from(fd.subarray(off, off + 32));
  const eq = g.equals(f);
  console.log('  off=0x' + off.toString(16).padStart(7) + ' ' + (eq ? 'OK  ' : 'DIFF') + '  guest=' + g.toString('hex') + (eq ? '' : '\n              file =' + f.toString('hex')));
}
