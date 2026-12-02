#!/usr/bin/env node
/* tools/gen-constants.js
 * Генерирует js/constants-data.js: таблицы числовых констант PI/UEFI, вычитанные
 * из заголовков edk2 (никаких значений «по памяти»).
 *   - #define NAME <число>  по списку префиксов
 *   - RETURN_* / EFI_* коды состояния из Base.h (ENCODE_ERROR / ENCODE_WARNING)
 *   - typedef enum { ... } ИМЯ;  по списку имён
 * Пересоздать: node BrowserUefiEmulator/tools/gen-constants.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT = path.join(ROOT, 'BrowserUefiEmulator', 'js', 'constants-data.js');

/* Файлы-источники (в них ищем #define и enum). */
const DIRS = [
  'MdePkg/Include/Pi', 'MdePkg/Include/Uefi', 'MdePkg/Include/Protocol',
  'MdePkg/Include/Ppi', 'MdePkg/Include/Guid', 'EmulatorPkg/Include',
];
const SINGLE = ['MdePkg/Include/Base.h', 'MdePkg/Include/Pi/PiForm.h'];

/* Префиксы интересующих #define. */
const PREFIXES = [
  'EFI_HOB_TYPE_', 'EFI_RESOURCE_', 'EFI_FV_FILETYPE_', 'EFI_SECTION_',
  'EFI_DEP_', 'EFI_FV_ATTRIBUTES_', 'EFI_FVB_', 'EFI_FVB2_',
  'EFI_PEI_PPI_DESCRIPTOR_', 'EFI_HOB_FIRMWARE_VOLUME', 'EFI_FFS_FILE_ATTRIBUTES',
  'EFI_FILE_ATTRIBUTE', 'EFI_VARIABLE_BOOT', 'EFI_VARIABLE_TIME', 'EFI_VARIABLE_NV',
  'EFI_MEMORY_', 'EFI_PAGE_', 'EFI_MAP_', 'EFI_GPT',
  'TPL_', 'BOOT_WITH_', 'BOOT_ON_', 'BOOT_IN_', 'EFI_TPL_',
];

/* Интересующие enum'ы. */
const ENUMS = [
  'EFI_MEMORY_TYPE', 'EFI_ALLOCATE_TYPE', 'EFI_LOCATE_SEARCH_TYPE',
  'EFI_BOOT_MODE', 'EFI_TPL', 'EFI_INTERFACE_TYPE', 'EFI_OPEN_PROTOCOL_MODE?',
];

function* files() {
  for (const d of DIRS) {
    const abs = path.join(ROOT, d);
    let ents; try { ents = fs.readdirSync(abs, { withFileTypes: true }); } catch (e) { continue; }
    for (const e of ents) if (e.isFile() && e.name.endsWith('.h')) yield path.join(abs, e.name);
  }
  for (const f of SINGLE) { const p = path.join(ROOT, f); if (fs.existsSync(p)) yield p; }
}

function stripComments(t) {
  return t.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ');
}

/* Разбирает макросы вида: #define NAME <числовое выражение> */
function parseDefines(text) {
  const out = new Map();
  const re = /^[ \t]*#[ \t]*define[ \t]+([A-Z][A-Z0-9_]*)[ \t]+(\(?[^ \t\r\n][^\r\n]*?)[ \t]*$/gm;
  let m;
  while ((m = re.exec(text))) {
    const name = m[1], expr = m[2].trim();
    if (!/^[-+]?(\(?\s*(0x[0-9a-fA-F]+|\d+))/.test(expr)) continue;
    const v = evalExpr(expr);
    if (v === null) continue;
    if (!out.has(name)) out.set(name, v);
  }
  return out;
}

/* Вычисляет простое арифметическое выражение из C-макроса (числа, скобки, <<, |, +, -, *, /). */
function evalExpr(expr) {
  let e = expr.replace(/\bULL?\b|\bL\b/g, '').replace(/\(\s*(unsigned[^)]*)\)/g, '').trim();
  if (/[A-Za-z_]/.test(e.replace(/\b0x[0-9a-fA-F]+\b/g, ''))) return null;
  e = e.replace(/(\d+)\s*<<\s*(\d+)/g, (_, a, b) => String(Number(a) * Math.pow(2, Number(b))));
  if (!/^[-+*/%()|&^<>\s0-9xXa-fA-F]+$/.test(e)) return null;
  try {
    const v = Function('"use strict";return (' + e + ');')();
    return typeof v === 'number' && Number.isFinite(v) ? v : null;
  } catch (err) { return null; }
}

/* Разбирает typedef enum { A, B = 5, C } ИМЯ;  */
function parseEnums(text) {
  const out = new Map();
  const re = /typedef\s+enum\s*\{([\s\S]*?)\}\s*([A-Za-z_][A-Za-z0-9_]*)\s*;/g;
  let m;
  while ((m = re.exec(text))) {
    const name = m[2], body = m[1];
    const map = new Map();
    let value = -1;
    for (let part of body.split(',')) {
      part = part.trim();
      if (!part) continue;
      const eq = part.indexOf('=');
      let n, v;
      if (eq < 0) { n = part; v = value + 1; }
      else { n = part.slice(0, eq).trim(); v = evalExpr(part.slice(eq + 1)); if (v === null) continue; }
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(n)) continue;
      value = v; map.set(n, v);
    }
    if (map.size) out.set(name, map);
  }
  return out;
}

const defines = new Map();
const enums = new Map();
for (const f of files()) {
  const text = stripComments(fs.readFileSync(f, 'utf8'));
  for (const [n, v] of parseDefines(text)) {
    if (PREFIXES.some((p) => n.startsWith(p)) && !defines.has(n)) defines.set(n, v);
  }
  for (const [n, map] of parseEnums(text)) if (!enums.has(n)) enums.set(n, map);
}

/* Коды состояния из Base.h: ENCODE_ERROR(n) = 0x8000000000000000 | n, ENCODE_WARNING(n) = n */
const baseH = stripComments(fs.readFileSync(path.join(ROOT, 'MdePkg/Include/Base.h'), 'utf8'));
const status = [];
{
  const re = /#\s*define\s+(RETURN_[A-Z0-9_]+)\s+ENCODE_(ERROR|WARNING)\s*\(\s*(\d+)\s*\)/g;
  let m;
  while ((m = re.exec(baseH))) {
    const code = BigInt(m[3]) | (m[2] === 'ERROR' ? 0x8000000000000000n : 0n);
    status.push([code, m[1].replace(/^RETURN_/, 'EFI_')]);
  }
  status.push([0n, 'EFI_SUCCESS']);
}
status.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

function group(prefixes) {
  const out = {};
  for (const [n, v] of defines) if (prefixes.some((p) => n.startsWith(p))) out[n] = v;
  return out;
}

const groups = {
  FV_FILETYPE: group(['EFI_FV_FILETYPE_']),
  SECTION_TYPE: group(['EFI_SECTION_']),
  DEPEX_OPCODE: group(['EFI_DEP_']),
  HOB_TYPE: group(['EFI_HOB_TYPE_']),
  RESOURCE_TYPE: group(['EFI_RESOURCE_']),
  FV_ATTRIBUTES: group(['EFI_FVB_', 'EFI_FVB2_']),
  PPI_DESCRIPTOR: group(['EFI_PEI_PPI_DESCRIPTOR_']),
  BOOT_MODE: group(['BOOT_WITH_', 'BOOT_ON_', 'BOOT_IN_']),
  TPL: group(['TPL_']),
};
for (const name of ENUMS) if (enums.has(name)) groups['ENUM_' + name.replace(/\?$/, '')] = Object.fromEntries(enums.get(name));

const lines = [];
lines.push('/* js/constants-data.js — АВТОГЕНЕРАЦИЯ. Источник: заголовки edk2 (Base.h, Pi/*.h, Uefi/*.h). */');
lines.push('/* Пересоздать: node BrowserUefiEmulator/tools/gen-constants.js */');
lines.push("'use strict';");
lines.push('const GEN_STATUS = [' + status.map(([c, n]) => `[${c}n, ${JSON.stringify(n)}]`).join(', ') + '];');
for (const [g, obj] of Object.entries(groups)) {
  const keys = Object.keys(obj).sort((a, b) => obj[a] - obj[b]);
  lines.push(`const GEN_${g} = {` + keys.map((k) => `${obj[k]}: ${JSON.stringify(k)}`).join(', ') + '};');
}
lines.push("if (typeof module !== 'undefined' && module.exports) module.exports = { GEN_STATUS, " +
  Object.keys(groups).map((g) => 'GEN_' + g).join(', ') + ' };');
lines.push('');
fs.writeFileSync(OUT, lines.join('\n'), 'utf8');
console.log('Записано ' + OUT);
console.log(' макросов: ' + defines.size + ', enum-ов: ' + enums.size + ', кодов статуса: ' + status.length);
for (const [g, obj] of Object.entries(groups)) console.log('  ' + g + ': ' + Object.keys(obj).length);
