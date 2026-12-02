'use strict';
/* dbg-ffs.js — скан FFS по байтам ФАЙЛА (не гостевой памяти) алгоритмом FwVol.c.
   usage: node dbg-ffs.js <fd> [--start=0x78] [--max=60] */
const fs = require('fs');
const fd = fs.readFileSync(process.argv[2]);
const arg = (n, d) => { const a = process.argv.find((s) => s.startsWith('--' + n + '=')); return a ? Number(BigInt(a.split('=')[1])) : d; };
const u8 = (o) => fd[o], u16 = (o) => fd[o] | (fd[u16 + 1] << 8), U16 = (o) => fd[o] | (fd[o + 1] << 8);
const u32 = (o) => fd.readUInt32LE(o);
const u24 = (o) => fd[o] | (fd[o + 1] << 8) | (fd[o + 2] << 16);
const GUID = (o) => {
  const b = fd.subarray(o, o + 16);
  const d1 = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  const d2 = (b[4] << 8) | b[5], d3 = (b[6] << 8) | b[7];
  const d4 = Array.from(b.subarray(8, 16)).map((x) => x.toString(16).padStart(2, '0')).join('');
  return d1.toString(16).padStart(8, '0') + '-' + d2.toString(16).padStart(4, '0') + '-' + d3.toString(16).padStart(4, '0') +
    '-' + d4.slice(0, 4) + '-' + d4.slice(4);
};
const fvLen = Number(fd.readBigUInt64LE(0x20));
const attrs = u32(0x2c);
const hdrLen = U16(0x30);
const hdrCk = U16(0x32);
const extOff = U16(0x34);
const revision = fd[0x37];
console.log('FvLength=0x' + fvLen.toString(16) + ' Attr=0x' + attrs.toString(16) + ' polarity=' + ((attrs & 0x800) ? 1 : 0));
console.log('HeaderLength=0x' + hdrLen.toString(16) + ' FvHdrChecksum=0x' + hdrCk.toString(16) +
  ' ExtHeaderOffset=0x' + extOff.toString(16) + ' Revision=' + revision);
console.log('BlockMap @0x38: blocks=0x' + u32(0x38).toString(16) + ' len=0x' + u32(0x3c).toString(16));
if (extOff) {
  console.log('ExtHeader @0x' + extOff.toString(16) + ': FvName=' + GUID(extOff) + ' size=0x' + u32(extOff + 16).toString(16));
}
const pol = (attrs & 0x800) ? 1 : 0;
const STATE = { 0x01: 'HDR_CONSTRUCTION', 0x02: 'HDR_VALID', 0x04: 'DATA_VALID', 0x08: 'MARKED_FOR_UPDATE', 0x10: 'DELETED', 0x20: 'HDR_INVALID' };
const TYPES = { 0x01: 'RAW', 0x02: 'PE32', 0x03: 'PIC', 0x04: 'DRIVER', 0x05: 'PEI_CORE', 0x06: 'DXE_CORE', 0x07: 'PEIM', 0x08: 'DRIVER_CONFIG', 0x09: 'DXE_DRIVER', 0x0a: 'FIRMWARE_VOLUME_IMAGE', 0x0b: 'COMBINED_PEIM_DRIVER', 0x0c: 'APPLICATION', 0x0d: 'SMM', 0x0e: 'FIRMWARE_IMAGE', 0x0f: 'FREE_SPACE', 0x10: 'FV_IMAGE2', 0x11: 'OEM', 0x12: 'DEBUG', 0x13: 'MPX', 0x14: 'FMP_CAPSULE', 0x15: 'ACPI', 0x16: 'SMM_CORE', 0x17: 'SMM_STANDALONE' };
const getFileState = (h) => { let st = u8(h + 0x17); if (pol) st = (~st) & 0xff; let hi = 0x80; while (hi && (hi & st) === 0) hi >>= 1; return hi; };
function calcSum(h) {
  let sum = 0;
  const isFfs2 = u8(h + 0x0c) === 0xff && u8(h + 0x0d) === 0xff;
  const n = isFfs2 ? 28 : 24;
  for (let i = 0; i < n; i++) sum = (sum + u8(h + i)) & 0xff;
  sum = (sum - u8(h + 0x17)) & 0xff;   // State
  sum = (sum - u8(h + 0x10)) & 0xff;   // IntegrityCheck.Checksum.File
  return sum;
}
let pos = arg('start', extOff ? ((extOff + u32(extOff + 16) + 7) & ~7) : hdrLen);
let max = arg('max', 60);
const occ = (l) => (l + 7) & ~7;
let i = 0;
console.log('--- scan from 0x' + pos.toString(16) + ' ---');
while (pos < fvLen - 24 && i++ < max) {
  const st = getFileState(pos);
  const type = u8(pos + 0xe);
  const size = u24(pos + 0xf);
  const raw = Buffer.from(fd.subarray(pos, pos + 24)).toString('hex');
  const cs = calcSum(pos);
  const sn = STATE[st] || ('0x' + st.toString(16));
  if (st === 0x04 || st === 0x08) {
    if (cs !== 0) { console.log('0x' + pos.toString(16).padStart(7) + ' ' + sn + ' CHECKSUM FAIL 0x' + cs.toString(16) + ' raw=' + raw + ' -> NOT_FOUND'); break; }
    console.log('0x' + pos.toString(16).padStart(7) + ' ' + sn.padEnd(18) + ' type=' + (TYPES[type] || type) +
      ' size=0x' + size.toString(16) + ' guid=' + GUID(pos));
    pos += occ(size);
  } else if (st === 0x20) { console.log('0x' + pos.toString(16).padStart(7) + ' HDR_INVALID'); pos += 24; }
  else if (st === 0x10) { console.log('0x' + pos.toString(16).padStart(7) + ' DELETED size=0x' + size.toString(16)); pos += occ(size); }
  else { console.log('0x' + pos.toString(16).padStart(7) + ' state=' + sn + ' -> default -> NOT_FOUND  raw=' + raw); break; }
}
console.log('entries visited:', i);
