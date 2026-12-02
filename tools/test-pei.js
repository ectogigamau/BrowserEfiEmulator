/* tools/test-pei.js — прогон РЕАЛЬНОГО PEI (SEC + PEI_CORE) из FV_RECOVERY.fd
 * через js/pei.js (интерпретатор x86-64 + thunk-сервисы EMU_THUNK).
 * Использование:
 *   node tools/test-pei.js [FdFile] [reportFile] [--limit N] [--trace N] [--dump]
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const argv = process.argv.slice(2);
const pos = argv.filter((a) => !a.startsWith('--'));
const opt = (name, def) => {
  const a = argv.find((x) => x.startsWith('--' + name + '='));
  return a ? a.slice(name.length + 3) : def;
};

const fdPath = pos[0] || path.join('..', 'Build', 'EmulatorX64', 'DEBUG_VS2019', 'FV', 'FV_RECOVERY.fd');
const reportPath = pos[1] || path.join(__dirname, '..', '..', 'temp', 'test-pei-report.txt');
const LIMIT = Number(opt('limit', 40000000));
const TRACE = Number(opt('trace', 0));

const root = path.join(__dirname, '..');
const ctx = {
  console, TextEncoder, TextDecoder, Uint8Array, Uint16Array, Uint32Array, Int8Array, Int16Array, Int32Array,
  ArrayBuffer, DataView, Math, JSON, Set, Map, WeakMap, Error, RangeError, TypeError, BigInt, BigInt64Array,
  BigUint64Array, Float32Array, Float64Array, Infinity, NaN, isNaN, isFinite, parseInt, parseFloat, String,
  Number, Object, Array, Boolean, RegExp, Symbol, Function, Promise
};
vm.createContext(ctx);
for (const f of ['js/constants-data.js', 'js/guids.js', 'js/guids-data.js', 'js/lzma.js',
  'js/tiano.js', 'js/fv.js', 'js/memory.js',
  ...(process.argv.includes('nojit') ? [] : ['js/jit.js']),   // браузерный путь — с JIT; nojit — чистый интерпретатор
  'js/pe.js', 'js/x86.js', 'js/gop.js', 'js/hostfs.js', 'js/pei.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const { Fv, Pei } = ctx;
const hx = Pei.hx, stName = Pei.stName;

const fd = fs.readFileSync(fdPath);
const out = [];
const say = (s) => { out.push(s); };

say('== test-pei: реальный PEI из ' + path.basename(fdPath) + ' ==');
say('FD: ' + fd.length + ' байт (0x' + fd.length.toString(16) + ')');

const eng = new ctx.Pei.PeiEngine({
  fvImage: new ctx.Uint8Array(fd),
  log: (m) => say('[log] ' + m),
  serial: (s) => say('[ser] ' + s)
});
eng.boot();

// трассировка (по желанию)
if (TRACE > 0) {
  let n = 0;
  eng.cpu.hooks.exec = (rip, cpu) => {
    if (n++ < TRACE) {
      say(`  ${hx(cpu.rip)} rax=${hx(cpu.rax)} rcx=${hx(cpu.rcx)} rdx=${hx(cpu.rdx)} ` +
          `rsi=${hx(cpu.rsi)} rdi=${hx(cpu.rdi)} rsp=${hx(cpu.rsp)}`);
    }
    return false;
  };
}

say('');
say('SEC entry = ' + hx(eng.sec.entry) + ' (ImageBase ' + hx(eng.sec.imageBase) + ', entryRva 0x' + eng.sec.entryRva.toString(16) + ')');
say('Hand-off  = ' + hx(eng.handoff) + '  PpiList = ' + hx(eng.secPpiList) + '  ThunkPpi = ' + hx(eng.thunkPpi));

const t0 = Date.now();
let r;
try {
  r = eng.run(LIMIT);
} catch (e) {
  r = { reason: 'exception', rip: eng.cpu ? eng.cpu.rip : 0n, total: eng.instrTotal, error: e };
}
const dt = Date.now() - t0;

say('');
say(`== Результат: reason=${r.reason} rip=${hx(r.rip)} инструкций=${r.total} за ${dt} мс ==`);
if (r.error) say('   ошибка: ' + String(r.error.message || r.error).split('\n')[0]);
if (r.error && r.error.detail && r.error.detail.bytes) {
  say('   байты: ' + r.error.detail.bytes.map((b) => b.toString(16).padStart(2, '0')).join(' '));
}

say('');
say(`-- Serial/Debug вывод (${(eng.serialLines || []).length} строк) --`);
for (const line of (eng.serialLines || []).slice(0, 120)) say('  | ' + line);

say('');
say(`-- Traps (${eng.traps.length}) --`);
const byKind = {};
for (const t of eng.traps) {
  const k = t.kind + ' ' + (t.text || t.detail || '').split(' ')[0];
  byKind[k] = (byKind[k] || 0) + 1;
}
for (const k of Object.keys(byKind).sort()) say(`  ${byKind[k]}x  ${k}`);
for (const t of eng.traps.slice(0, 12)) {
  say(`  @${t.rip} ${t.kind}: ${t.text || t.detail || ''}`);
}

const hobs = eng.dumpHobs();
say('');
say(`-- HOB-список: ${hobs.length} записей (база ${hobs.length ? hx(hobs[0].addr) : '—'}) --`);
const T = Pei; // для стиля
for (const h of hobs.slice(0, 80)) {
  let extra = '';
  if (h.typeName === 'HANDOFF') {
    extra = ` bootMode=${h.bootMode} efiTop=${hx(h.efiMemoryTop)} efiBot=${hx(h.efiMemoryBottom)} free=[${hx(h.freeBottom)}..${hx(h.freeTop)}] endOfList=${hx(h.endOfHobList)}`;
  } else if (h.typeName === 'MEMORY_ALLOCATION') {
    extra = ` guid=${h.guid} start=${hx(h.allocationStart)} size=0x${h.allocationSize.toString(16)} type=${h.memoryType}`;
  } else if (h.typeName === 'RESOURCE') {
    const RT = { 0: 'SystemMemory', 1: 'MemoryMappedIO', 2: 'MemoryMappedIOPortSpace', 3: 'PersistentMemory' };
    extra = ` ${RT[h.resType] || h.resType} [${hx(h.physicalStart)}..+0x${h.resourceLength.toString(16)}] attr=0x${h.resAttributes.toString(16)}`;
  } else if (h.typeName === 'FV') {
    extra = ` base=${hx(h.baseAddress)} len=0x${h.length.toString(16)}`;
  } else if (h.typeName === 'FV2' || h.typeName === 'FV3') {
    extra = ` base=${hx(h.baseAddress)} len=0x${h.length.toString(16)}`;
  } else if (h.typeName === 'CPU') {
    extra = ` mpSize=0x${h.sizeOfMemory.toString(16)} pageSize=${h.pageSize}KB`;
  } else if (h.typeName === 'GUID_EXTENSION') {
    extra = ` guid=${h.guid} data=${h.dataLen}B`;
  }
  say(`  ${hx(h.addr).padEnd(16)} ${h.typeName.padEnd(20)} len=${String(h.length).padEnd(6)}${extra}`);
}

say('');
say('-- Итог --');
say('  инструкций: ' + r.total);
say('  пост-код (port 0x80): 0x' + (eng.postCode || 0).toString(16));
say('  раппортов ReportStatusCode: ' + (eng.serialLines || []).length);
const sm = eng.mem.summary();
say('  память: страниц=' + sm.pagesUsed + ' (' + (sm.bytesUsed / 1048576).toFixed(1) + ' МБ) регионов=' + sm.regions.length +
    ' арены=' + sm.arenas.map((a) => a.name + ':' + ((a.end - a.base - a.used) >> 20) + 'Мсв').join(','));

fs.mkdirSync(path.dirname(reportPath), { recursive: true });
fs.writeFileSync(reportPath, out.join('\n') + '\n', 'utf8');
console.log(out.slice(-30).join('\n'));
console.log('\nПолный отчёт: ' + reportPath);
