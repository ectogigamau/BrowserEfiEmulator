// tool: извлекает точные значения GUID из заголовков/dec-файлов edk2 (построчно, комментарии отбрасываются)
const fs = require('fs'), path = require('path');
const roots = ['MdePkg/Include', 'MdeModulePkg/Include', 'EmulatorPkg/Include', 'UefiCpuPkg/Include',
  'MdePkg/MdePkg.dec', 'MdeModulePkg/MdeModulePkg.dec', 'EmulatorPkg/EmulatorPkg.dec', 'NetworkPkg/Include'];
const names = process.argv.slice(2);
const out = new Map();

function stripComments(s) {
  return s.replace(/\/\/.*$/, '').replace(/\/\*.*?\*\//g, '').replace(/#(?!\s*\{).*/g, (m) => (/[0-9a-fA-Fx]/.test(m) ? '' : m));
}

function fromLines(lines, startIdx) {
  let acc = '';
  for (let i = startIdx; i < Math.min(lines.length, startIdx + 8); i++) {
    let l = lines[i];
    if (i > startIdx) {
      const t = l.trim();
      if (t.startsWith('///') || t.startsWith('//*')) continue;
    }
    acc += ' ' + stripComments(l);
    const nums = acc.match(/0x[0-9a-fA-F]+/g);
    if (nums && nums.length >= 11) {
      const v = nums.slice(0, 11).map((x) => parseInt(x, 16));
      const hex = v[0].toString(16).padStart(8, '0') + v[1].toString(16).padStart(4, '0') + v[2].toString(16).padStart(4, '0') +
        v.slice(3, 11).map((x) => x.toString(16).padStart(2, '0')).join('');
      return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20, 32)].join('-').toUpperCase();
    }
  }
  return null;
}

function scanFile(p) {
  let txt; try { txt = fs.readFileSync(p, 'utf8'); } catch (e) { return; }
  const lines = txt.split(/\r?\n/);
  for (const n of names) {
    if (out.has(n)) continue;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const at = line.indexOf(n);
      if (at < 0) continue;
      const rest = line.slice(at + n.length);
      if (/^[A-Za-z0-9_]/.test(rest)) continue;
      if (/^\s*(\/\/|\*)/.test(line.slice(0, at))) continue;         // имя внутри комментария
      const isDefine = /#\s*define/.test(line);
      const isDec = /\.dec$/.test(p);
      if (!isDefine && !isDec) continue;
      const g = fromLines(lines, i);
      if (g) { out.set(n, g); break; }
    }
  }
}
function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p); else if (/\.(h|dec)$/.test(e.name)) scanFile(p);
  }
}
for (const r of roots) if (fs.existsSync(r)) { if (fs.statSync(r).isDirectory()) walk(r); else scanFile(r); }
for (const n of names) console.log(`'${n}': '${out.get(n) || 'NOT_FOUND'}',`);
