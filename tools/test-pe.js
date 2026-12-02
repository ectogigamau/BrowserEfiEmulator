/* tools/test-pe.js — проверка js/pe.js на реальных модулях FV_RECOVERY.fd.
 * Использование: node tools/test-pe.js <FdFile> [reportFile]
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const fdPath = process.argv[2];
const reportPath = process.argv[3] || path.join(__dirname, 'test-pe-report.txt');
if (!fdPath) { console.error('usage: node test-pe.js <fd> [report]'); process.exit(2); }
const fd = fs.readFileSync(fdPath);

const root = path.join(__dirname, '..');
const ctx = { console, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView,
  Math, JSON, Set, Map, Error, BigInt };
vm.createContext(ctx);
for (const f of ['js/constants-data.js', 'js/guids.js', 'js/guids-data.js',
  'js/lzma.js', 'js/tiano.js', 'js/fv.js', 'js/memory.js', 'js/pe.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const Pe = vm.runInContext('Pe', ctx);
const Memory = vm.runInContext('Memory', ctx);
const sectionBytes = ctx.Fv.sectionBytes;

const out = [];
let fails = 0;
function say(s) { out.push(s); }
function check(cond, msg) { say((cond ? 'PASS  ' : 'FAIL  ') + msg); if (!cond) fails++; }

say('FD: ' + fdPath + '  size=0x' + fd.length.toString(16));
const res = ctx.Fv.parseFd(fd);
const rec = res.volumes.find((v) => v.off === 0);
check(!!rec, 'FV_RECOVERY разобран');

/* ---- 1. Парсинг всех PE32 секций (секция может лежать в потоке распаковки) ---- */
const peModules = [];
for (const v of res.volumes) for (const f of v.files) {
  for (const s of ctx.Fv.findSections(f.sections, 0x10)) peModules.push({ file: f, sec: s });
}
say('PE32-секций: ' + peModules.length);
let ok = 0, pe32plus = 0, ia32 = 0, withReloc = 0;
const errs = [];
for (const m of peModules) {
  m.bytes = sectionBytes(m.sec);
  try {
    const info = Pe.parseAny(m.bytes, 0);
    m.info = info;
    ok++;
    if (info.kind === 'pe32+') pe32plus++;
    if (info.machine === 0x14c) ia32++;
    if (info.relocSize > 0) withReloc++;
  } catch (e) {
    errs.push((m.file.ui || m.file.name) + ': ' + e.message);
  }
}
check(ok === peModules.length, 'все PE32 секции распарсились (' + ok + '/' + peModules.length + ')');
for (const e of errs.slice(0, 5)) say('  ! ' + e);
check(pe32plus === peModules.length, 'все модули pe32+ (x64, magic 0x20b)');
say('IA32: ' + ia32 + ', с каталогом релокаций: ' + withReloc);
check(withReloc === peModules.length, 'у всех есть reloc directory');

/* ---- 2. PeiCore: поля заголовка ---- */
const pick = (ui) => peModules.find((m) => m.file.ui === ui);
const pc = pick('PEI Core') || peModules.find((m) => m.file.typeName === 'PEI_CORE');
if (pc && pc.info) {
  const i = pc.info;
  say('PeiCore: entry=0x' + i.entryRva.toString(16) + ' imageBase=0x' + i.imageBase.toString(16) +
    ' sizeOfImage=0x' + i.sizeOfImage.toString(16) + ' reloc=0x' + i.relocRva.toString(16) +
    '/0x' + i.relocSize.toString(16) + ' sect=' + i.numberOfSections);
  check(i.machine === 0x8664 && i.kind === 'pe32+', 'PeiCore: x64 pe32+');
  check(i.entryRva > 0 && i.entryRva < i.sizeOfImage, 'PeiCore: entry в образе');
  check(i.sizeOfHeaders >= 0x40 && i.sizeOfHeaders <= 0x1000, 'PeiCore: SizeOfHeaders правдоподобен');
  check(i.sections.length === i.numberOfSections && i.sections.length >= 3, 'PeiCore: секции (>=3)');
  check(i.sections.some((s) => s.code), 'PeiCore: есть кодовая секция (.text)');
  say(Pe.describe(i));
}

/* Проверка DIR64: исходное значение из файла (по RVA->raw) + delta == значение в памяти гостя. */
function verifyDir64(m, mem, base, limit) {
  const info = m.info;
  const delta = base - info.imageBase;
  const dv = new DataView(m.bytes.buffer, m.bytes.byteOffset, m.bytes.byteLength);
  let checked = 0, bad = 0, other = 0;
  let p = info.relocRva;
  const rend = info.relocRva + info.relocSize;
  while (p + 8 <= rend && checked < limit) {
    const pageRva = dv.getUint32(p, true);
    const blockEnd = p + dv.getUint32(p + 4, true);
    if (blockEnd <= p + 8 || blockEnd > rend) break;
    for (let q = p + 8; q + 2 <= blockEnd && checked < limit; q += 2) {
      const e = dv.getUint16(q, true);
      const type = e >> 12;
      if (type !== 10) { if (type !== 0) other++; continue; }
      const rva = pageRva + (e & 0xfff);
      const raw = Pe.rvaToRaw(info, rva);
      if (raw < 0 || raw + 8 > m.bytes.length) { other++; continue; }
      let orig = 0n;
      for (let k = 7; k >= 0; k--) orig = (orig << 8n) | BigInt(m.bytes[raw + k]);
      const got = mem.readU64(base + rva);
      const want = (orig + BigInt(delta)) & 0xFFFFFFFFFFFFFFFFn;
      checked++;
      if (got !== want) bad++;
    }
    p = blockEnd;
  }
  return { checked, bad, other };
}

/* ---- 3. Загрузка SecCore в память гостя + проверка DIR64 ---- */
const sc = pick('Sec Core') || peModules.find((m) => m.file.typeName === 'SECURITY_CORE');
if (sc && sc.info) {
  const mem = new Memory();
  const LOAD = 0x200000;
  const info = sc.info;
  mem.addRegion(LOAD, info.sizeOfImage + 0x10000, 'test-load');
  const r = Pe.loadToMemory(mem, info, sc.bytes, 0, LOAD);
  check(r.entry === LOAD + info.entryRva, 'loadToMemory: entry = base+entryRva');
  check(mem.readU16(LOAD) === 0x5a4d, 'loadToMemory: MZ на месте');
  const text = info.sections.find((s) => s.code);
  if (text) check(mem.readU8(LOAD + text.rva) === sc.bytes[text.rawOff], 'loadToMemory: .text скопирована');
  const v = verifyDir64(sc, mem, LOAD, 1000);
  say('SecCore DIR64 проверено: ' + v.checked + ', ошибок: ' + v.bad + ', прочих типов: ' + v.other);
  check(v.checked > 0, 'SecCore: есть DIR64 релокации (проверено ' + v.checked + ')');
  check(v.bad === 0, 'SecCore: все DIR64 применились верно');
}

/* ---- 4. Пакетная загрузка всех модулей со смещением базы + сводная проверка DIR64 ---- */
let loadOk = 0, loadFail = 0, relChecked = 0, relBad = 0;
for (const m of peModules) {
  if (!m.info) continue;
  const mem = new Memory();
  const L = 0x10000000 + loadOk * 0x2000000;
  try {
    mem.addRegion(L, m.info.sizeOfImage + 0x100000, 'load');
    Pe.loadToMemory(mem, m.info, m.bytes, 0, L);
    const v = verifyDir64(m, mem, L, 20000);
    relChecked += v.checked; relBad += v.bad;
    loadOk++;
  } catch (e) { loadFail++; say('  ! ' + (m.file.ui || m.file.name) + ': ' + e.message); }
}
check(loadFail === 0, 'все модули загрузились с релокациями (' + loadOk + ' шт., fail=' + loadFail + ')');
say('DIR64 по всем модулям: проверено ' + relChecked + ', ошибок ' + relBad);
check(relChecked > 500, 'суммарно проверено >500 DIR64 записей');
check(relBad === 0, 'нет ошибок применения DIR64 ни в одном модуле');

/* ---- 5. Кросс-проверка: entry во всех образах указывает в коновую секцию ---- */
let entryInCode = 0, entryBad = 0;
for (const m of peModules) {
  if (!m.info) continue;
  const hit = m.info.sections.find((s) =>
    m.info.entryRva >= s.rva && m.info.entryRva < s.rva + Math.max(s.virtSize, s.rawSize));
  if (hit && hit.executable) entryInCode++; else entryBad++;
}
check(entryBad === 0, 'entry каждого образа внутри исполняемой секции (ok=' + entryInCode + ')');

say('');
say(fails === 0 ? '=== ALL PASS ===' : '=== FAILS: ' + fails + ' ===');
fs.writeFileSync(reportPath, out.join('\r\n'), 'utf8');
console.log('report -> ' + reportPath + '  fails=' + fails);
