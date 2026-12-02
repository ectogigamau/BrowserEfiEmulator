/* tools/test-fv.js — прогон js/fv.js на реальном FD-образе (Node, vm-контекст
 * в том же порядке скриптов, что и index.html).  Использование:
 *   node tools/test-fv.js [путь.fd] [файл_отчёта.txt]
 */
'use strict';
const vm = require('vm');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const fdPath = process.argv[2] ||
  'D:\\_SOURCE\\_harness\\edk2\\Build\\EmulatorX64\\DEBUG_VS2019\\FV\\FV_RECOVERY.fd';
const reportPath = process.argv[3] || path.join(process.env.TEMP || '.', 'fv_test_report.txt');

/* ---- контекст как в браузере ---- */
const ctx = { console };
ctx.window = ctx;
vm.createContext(ctx);
for (const f of ['js/constants-data.js', 'js/guids.js', 'js/guids-data.js',
                 'js/lzma.js', 'js/tiano.js', 'js/fv.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}

const out = [];
const say = (s) => out.push(s);
let fails = 0;
function check(cond, label) {
  say((cond ? 'PASS  ' : 'FAIL  ') + label);
  if (!cond) fails++;
}

const fd = new Uint8Array(fs.readFileSync(fdPath));
say('FD: ' + fdPath + '  size=0x' + fd.length.toString(16) + ' (' + fd.length + ')');

const t0 = Date.now();
const res = ctx.Fv.parseFd(fd);
const tParse = Date.now() - t0;
say('parseFd: ' + res.volumes.length + ' volumes, ' + tParse + ' ms');
say('');

/* ---- 1. Тома ---- */
check(res.volumes.length >= 2, 'найдено томов >= 2 (RECOVERY_FV + NV)');
const rec = res.volumes.find((v) => v.fsName === 'FFS2' && v.off === 0);
const nv = res.volumes.find((v) => v.kind === 'nvdata');
check(!!rec, 'FV_RECOVERY @0x0 как FFS2');
check(!!nv, 'NV FV (gEfiSystemNvDataFvGuid) найден');
if (nv) check(nv.off === 0xC80000, 'NV FV @0xC80000 (факт 0x' + nv.off.toString(16) + ')');
if (rec) {
  check(rec.checksumOk, 'шапка FV_RECOVERY: контрольная сумма');
  check(rec.blockMapOk, 'шапка FV_RECOVERY: BlockMap == FvLength');
  check(rec.fvLength === 0xC80000, 'FV_RECOVERY fvLength == 0xC80000 (факт 0x' + rec.fvLength.toString(16) + ')');
  say('  extHeader: ' + (rec.extHeader ? rec.extHeader.fvName + ' "' + rec.extHeader.fvNameLabel + '"' : 'нет'));
}

/* ---- 2. Файлы PEI ---- */
const expectUi = ['Sec Core', 'PEI Core', 'PeiCommon', 'Status Code Handler PEI',
  'PeimStartup', 'PeiVariables Driver', 'Pei Flash Map', 'Thunk PPI to Protocol PEI'];
const files = rec ? rec.files.filter((f) => !f.deleted) : [];
say('');
say('FV_RECOVERY файлов: ' + files.length + ' (по типам: ' +
  JSON.stringify(rec ? rec.stats.byType : {}) + ')');
check(rec ? rec.stats.byType.SECURITY_CORE === 1 : false, 'ровно 1 SECURITY_CORE');
check(rec ? rec.stats.byType.PEI_CORE === 1 : false, 'ровно 1 PEI_CORE');
check(files.length >= 14, 'файлов >= 14 (PEI-модули + DXE_CORE + DXE-драйверы)');

function deepFind(vols, pred) {
  for (const v of vols) for (const f of v.files) {
    if (pred(f)) return f;
  }
  return null;
}
for (const ui of expectUi) {
  const f = deepFind(res.volumes, (x) => x.ui === ui);
  say('  UI «' + ui + '»: ' + (f ? 'найден @' + f.off.toString(16) + ' ' + f.typeName + ' ' + f.size : 'НЕТ'));
}

/* ---- 3. Секции/распаковка ---- */
let compTotal = 0, compOk = 0, pe32 = 0, te = 0, depex = 0, fvImg = 0, uiSec = 0, badSum = 0;
(function scanAll(vols) {
  for (const v of vols) for (const f of v.files) {
    if (!f.headerChecksumOk || !f.dataChecksumOk) badSum++;
    ctx.Fv.findSection; // noop
    (function scan(secs) {
      for (const s of secs || []) {
        if (s.type === 1) { compTotal++; if (s.children && s.children.length) compOk++; scan(s.children); }
        else if (s.type === 2) { compTotal++; if (s.children && s.children.length) compOk++; scan(s.children); }
        else if (s.type === 0x10) pe32++;
        else if (s.type === 0x12) te++;
        else if (s.type === 0x13 || s.type === 0x1b) depex++;
        else if (s.type === 0x17) { fvImg++; if (s.fv) scanAll([s.fv]); }
        else if (s.type === 0x15) uiSec++;
      }
    })(f.sections);
  }
})(res.volumes);
say('');
say('инкапсилирующих секций: ' + compTotal + ', распаковано успешно: ' + compOk);
say('PE32: ' + pe32 + ', TE: ' + te + ', DEPEX: ' + depex + ', FV_IMAGE: ' + fvImg + ', UI: ' + uiSec);
say('файлов с битой контрольной суммой: ' + badSum);
check(compTotal > 0, 'есть COMPRESSION/GUID_DEFINED секции');
check(compOk === compTotal, 'все инкапсулирующие секции распакованы (' + compOk + '/' + compTotal + ')');
check(pe32 >= 20, 'PE32 секций >= 20 (факт ' + pe32 + ')');
check(badSum === 0, 'все FFS-контрольные суммы бьются');

/* ---- 4. DXE_CORE: в EmulatorPkg.fdf DXE_CORE — обычный FILE внутри FvRecovery
   (отдельного DXEFV/FV_IMAGE в этом FD нет; сигнатуры "_FVH" внутри PE32 —
   ложные, отсекаются проверкой шапки). ---- */
const dxeCore = deepFind(res.volumes, (x) => x.typeName === 'DXE_CORE');
check(!!dxeCore, 'DXE_CORE найден как FILE в FV_RECOVERY');
if (dxeCore) say('DXE_CORE: @' + dxeCore.off.toString(16) + ' size=' + dxeCore.size + ' ' + (dxeCore.ui || dxeCore.name));
check(!rec || rec.stats.byType.FV_IMAGE === undefined || fvImg === 0,
  'вложенных FV_IMAGE нет (как в EmulatorPkg.fdf)');

/* ---- 5. PE32 machine ---- */
const peiCore = deepFind(res.volumes, (x) => x.typeName === 'PEI_CORE');
if (peiCore) {
  const pe32sec = ctx.Fv.findSection(peiCore.sections, 0x10);
  if (pe32sec) {
    const b = fd, o = pe32sec.dataOff;
    const mz = b[o] === 0x4D && b[o + 1] === 0x5A;
    const lfanew = b[o + 0x3c] | (b[o + 0x3d] << 8);
    const mach = b[o + lfanew + 4] | (b[o + lfanew + 5] << 8);
    say('PeiCore PE32: MZ=' + mz + ' machine=0x' + mach.toString(16));
    check(mz && mach === 0x8664, 'PeiCore — PE32+ x64 (0x8664)');
  } else check(false, 'PeiCore: PE32 секция найдена');
}

/* ---- 6. DEPEX текст ---- */
const withDepex = files.filter((f) => f.depex);
say('');
say('depex-файлов: ' + withDepex.length);
for (const f of withDepex.slice(0, 6)) say('  ' + (f.ui || f.name) + ': ' + f.depex.text);

/* ---- 7. Полная сводка в отчёт ---- */
say('');
say('================ СВОДКА ================');
say(ctx.Fv.summarize(res));

say('');
say(fails === 0 ? '=== ALL PASS ===' : '=== FAILS: ' + fails + ' ===');
fs.writeFileSync(reportPath, out.join('\r\n'), 'utf8');
console.log('report -> ' + reportPath + '  fails=' + fails);
