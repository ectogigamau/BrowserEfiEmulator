'use strict';
// BrowserUefiEmulator/tools/make-fd.js — восстановить чистый FV_RECOVERY.fd:
// FVRECOVERY.Fv (XIP-образ, не трогается хостом) + NV-область (0x20000) из текущего .fd.
// Проблема: WinHost.exe маппит .fd через CreateFileMapping и применяет PE-фикстуры
// XIP-образов ПОВЕРХ файла (ImageBase/фикстуры получают хост-адреса каждой сессии).
// Использование: node BrowserUefiEmulator/tools/make-fd.js [edk2Root]
const fs = require('fs'), path = require('path');
const root = process.argv[2] || '.';
const fvP = path.join(root, 'Build/EmulatorX64/DEBUG_VS2019/FV/FVRECOVERY.Fv');
const fdP = path.join(root, 'Build/EmulatorX64/DEBUG_VS2019/FV/FV_RECOVERY.fd');
const outP = path.join(root, 'temp/fd/FV_RECOVERY.fd');
const fv = fs.readFileSync(fvP), fd = fs.readFileSync(fdP);
if (fv.length !== 0xc80000) throw new Error('unexpected Fv size 0x' + fv.length.toString(16));
if (fd.length !== 0xca0000) throw new Error('unexpected fd size 0x' + fd.length.toString(16));
const out = Buffer.concat([fv, fd.subarray(0xc80000)]); // FV_RECOVERY + NV storage
fs.mkdirSync(path.dirname(outP), { recursive: true });
fs.writeFileSync(outP, out);
// самопроверка: SEC и PeiCore заголовки
for (const [n, o] of [['SEC', 0x2000], ['PeiCore', 0xf000], ['PcdPeim', 0x35000]]) {
  const lf = out.readUInt32LE(o + 0x3c), opt = o + lf + 24;
  const magic = out.readUInt16LE(opt);
  const base = magic === 0x20b ? out.readBigUInt64LE(opt + 24) : BigInt(out.readUInt32LE(opt + 28));
  console.log(n, 'base=0x' + base.toString(16));
}
console.log('WROTE', outP, out.length, 'bytes (sha1 head)', out.subarray(0, 0x100).toString('hex').slice(0, 24));
