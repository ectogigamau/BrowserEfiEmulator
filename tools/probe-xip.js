/* probe-xip.js — проверить SEC/PEI_CORE: выравнивания, точки входа, смещения в FV */
'use strict';
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');

/* контекст как в браузере (как в tools/test-fv.js): без require */
const ctx = { console };
ctx.window = ctx;
vm.createContext(ctx);
for (const f of ['js/constants-data.js', 'js/guids.js', 'js/guids-data.js',
  'js/lzma.js', 'js/tiano.js', 'js/fv.js', 'js/pe.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const Fv = vm.runInContext('Fv', ctx);
const Pe = vm.runInContext('Pe', ctx);

const fdPath = process.argv[2] || path.join(root, '..', 'Build/EmulatorX64/DEBUG_VS2019/FV/FV_RECOVERY.fd');
const fd = fs.readFileSync(path.resolve(fdPath));
const img = new Uint8Array(fd);
const vols = Fv.findVolumes(img);
console.log('volumes:', vols.map((v) => '0x' + v.off.toString(16)).join(', '));
const vol = Fv.parseVolume(img, vols[0].off);
console.log('FV files:', vol.files.length);
for (const f of vol.files) {
  if (!/SEC|PEI_CORE|DXE_CORE/.test(f.typeName)) continue;
  const pe32 = Fv.findSection(f.sections, 0x10);
  if (!pe32) { console.log(f.typeName, f.guid, '— нет PE32'); continue; }
  const info = Pe.parseAny(pe32.buf, pe32.dataOff);
  console.log('=== ' + f.typeName + ' "' + (f.ui || '') + '" guid=' + f.guid);
  console.log('  fileOff=0x' + f.off.toString(16) + ' pe32AbsOff=0x' + pe32.dataOff.toString(16));
  console.log('  kind=' + info.kind + ' entryRva=0x' + info.entryRva.toString(16) +
    ' imageBase=0x' + BigInt(info.imageBase).toString(16) + ' sizeOfImage=0x' + info.sizeOfImage.toString(16));
  console.log('  secAlign=0x' + (info.sectionAlignment || 0).toString(16) +
    ' fileAlign=0x' + (info.fileAlignment || 0).toString(16));
  console.log('  reloc=0x' + (info.relocRva || 0).toString(16) + '+0x' + (info.relocSize || 0).toString(16));
  const rawEnd = info.sections.reduce((m, s) => Math.max(m, (s.rawOff || 0) + (s.rawSize || 0)), info.sizeOfHeaders || 0);
  console.log('  rawEnd=0x' + rawEnd.toString(16) + ' sizeOfImage=0x' + info.sizeOfImage.toString(16));
}
