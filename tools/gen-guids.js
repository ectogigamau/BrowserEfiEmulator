#!/usr/bin/env node
/* tools/gen-guids.js
 * Генерирует js/guids-data.js — справочник «имя GUID -> строка» на основе
 * РЕАЛЬНЫХ исходников edk2 (.dec секции [Guids], #define *_GUID в заголовках Include).
 * Так справочник имён не зависит от того, что «помнит» автор.
 *
 * Запуск:  node BrowserUefiEmulator/tools/gen-guids.js [--packages MdePkg,MdeModulePkg,...]
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT = path.join(ROOT, 'BrowserUefiEmulator', 'js', 'guids-data.js');

const argv = process.argv.slice(2);
function argVal(name, def) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : def;
}
const PACKAGES = argVal('--packages',
  'MdePkg,MdeModulePkg,EmulatorPkg,UefiCpuPkg,SecurityPkg,EmbeddedPkg,NetworkPkg,' +
  'ShellPkg,PcAtChipsetPkg,IntelFrameworkModulePkg,IntelFrameworkPkg,OptionRomPkg,MqttPkg')
  .split(',').map((s) => s.trim()).filter(Boolean);

/* Удаляет комментарии: в .dec — строки с # (формат EDK2 INF-синтаксиса),
   в .h — двойной слэш и блочные комментарии.
   Без этого апострофы в тексте комментариев съедали бы куски файлов. */
function stripComments(text, hashComments) {
  if (hashComments) {
    text = text.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  }
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i], d = text[i + 1];
    if (c === '/' && d === '/') { while (i < n && text[i] !== '\n') i++; continue; }
    if (c === '/' && d === '*') { i += 2; while (i < n && !(text[i] === '*' && text[i + 1] === '/')) i++; i += 2; continue; }
    if (c === '"' || c === "'") {
      const q = c; out += c; i++;
      while (i < n) { out += text[i]; if (text[i] === '\\') { out += text[i + 1]; i += 2; continue; } if (text[i] === q) { i++; break; } i++; }
      continue;
    }
    out += c; i++;
  }
  return out;
}

/* Имя + инициализатор GUID'а:  NAME = { 0x1, 0x2, 0x3, { 8 значений } }
   или                       #define NAME \  { ... } (переносы через backslash) */
const GUID_RE = /([A-Za-z_][A-Za-z0-9_]*)[\s\\=]*\{\s*(0x[0-9a-fA-F]{1,8})\s*,\s*(0x[0-9a-fA-F]{1,4})\s*,\s*(0x[0-9a-fA-F]{1,4})\s*,\s*\{\s*0x([0-9a-fA-F]{1,2})\s*,\s*0x([0-9a-fA-F]{1,2})\s*,\s*0x([0-9a-fA-F]{1,2})\s*,\s*0x([0-9a-fA-F]{1,2})\s*,\s*0x([0-9a-fA-F]{1,2})\s*,\s*0x([0-9a-fA-F]{1,2})\s*,\s*0x([0-9a-fA-F]{1,2})\s*,\s*0x([0-9a-fA-F]{1,2})\s*\}\s*\}/g;

function canonical(m) {
  const d1 = parseInt(m[2], 16) >>> 0;
  const d2 = parseInt(m[3], 16) & 0xffff;
  const d3 = parseInt(m[4], 16) & 0xffff;
  const tail = m.slice(5, 13).map((x) => parseInt(x, 16).toString(16).padStart(2, '0').toUpperCase());
  return d1.toString(16).toUpperCase().padStart(8, '0') + '-' +
    d2.toString(16).toUpperCase().padStart(4, '0') + '-' +
    d3.toString(16).toUpperCase().padStart(4, '0') + '-' +
    tail.slice(0, 2).join('') + '-' + tail.slice(2).join('');
}

function* walk(dir) {
  let ents;
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) yield* walk(p);
    else if (/\.(dec|h)$/.test(e.name)) yield p;
  }
}

const map = new Map();   // GUID -> name
const conflicts = [];

for (const pkg of PACKAGES) {
  const pkgDir = path.join(ROOT, pkg);
  if (!fs.existsSync(pkgDir)) { console.error(`пропущен пакет: ${pkg}`); continue; }
  for (const file of walk(pkgDir)) {
    if (file.endsWith('.h') && !/[\\/]Include[\\/]/.test(file)) continue;
    const text = stripComments(fs.readFileSync(file, 'utf8'), file.endsWith('.dec'));
    let m;
    GUID_RE.lastIndex = 0;
    while ((m = GUID_RE.exec(text))) {
      const name = m[1];
      if (!/GUID$/i.test(name) && !/^g[A-Z]/.test(name)) continue;
      const g = canonical(m);
      const prev = map.get(g);
      if (prev && prev !== name) conflicts.push(`${g}: ${prev} | ${name} (${path.relative(ROOT, file)})`);
      // Имена вида gXxxProtocolGuid предпочтительнее макросов EFI_*_GUID
      if (!prev || (/^g/.test(name) && /^EFI|^EMU|^LZMA/.test(prev))) map.set(g, name);
      else if (prev && /^g/.test(prev) && /^EFI|^EMU|^LZMA/.test(name)) { /* оставляем g-имя */ }
    }
  }
}

const entries = [...map.entries()].sort((a, b) => a[1].localeCompare(b[1]));
const lines = [];
lines.push('/* js/guids-data.js — АВТОГЕНЕРАЦИЯ, не править вручную. */');
lines.push('/* Источник: исходники edk2 — файлы .dec (секции [Guids]) и заголовки Include. */');
lines.push(`/* Пакеты: ${PACKAGES.join(', ')} */`);
lines.push(`/* Записей: ${entries.length}. Пересоздать: node BrowserUefiEmulator/tools/gen-guids.js */`);
lines.push("'use strict';");
lines.push('registerGuids({');
for (const [g, name] of entries) lines.push(`  ${JSON.stringify(name)}: ${JSON.stringify(g)},`);
lines.push('});');
lines.push('');
lines.push("if (typeof module !== 'undefined' && module.exports) module.exports = { GUID_NAMES };");
lines.push('');

fs.writeFileSync(OUT, lines.join('\n'), 'utf8');
console.log(`Записано ${OUT}`);
console.log(`Записей GUID: ${entries.length}`);
if (conflicts.length) {
  console.log('Конфликты имён для одного GUID (первое оставлено):');
  for (const c of conflicts.slice(0, 15)) console.log('  ' + c);
}
