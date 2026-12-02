'use strict';
/* dbg-ffs2.js — трассировка SecFfsFindNextFile/LocatePpi внутри boot() + кольцо RIP. */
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
const out = [];
const say = (s) => { out.push(s); if (out.length <= 40) console.log(s); };
const hx = (v) => '0x' + (typeof v === 'bigint' ? v : BigInt(Math.round(Number(v)))).toString(16);

const eng = new ctx.Pei.PeiEngine({ fvImage: new ctx.Uint8Array(fd), log: () => {}, serial: () => {} });
eng.boot();
const V = { find: 0x102004068, gfs: 0x102003ef8, cks: 0x102003f54, loc: 0x102003dd8, cmp: 0x102004b1c };
const ring = []; let rc = 0, nline = 0;
const g = (a, n) => { let s = ''; for (let i = 0; i < n; i++) s += eng.mem.readU8(a + i).toString(16).padStart(2, '0'); return s; };
const rd = (a) => { try { return hx(eng.mem.readPtr(a)); } catch (e) { return '!'; } };
const one = new Map();
eng.cpu.hooks.exec = function (rip0, c) {
  const rip = Number(rip0);
  if (rc++ < 20000) { if (ring.length < 120) ring.push(rip); else ring[rc % 120] = rip; }
  if (nline >= 400) return false;
  if (one.has(rip)) {
    const info = one.get(rip); one.delete(rip);
    say('  ret ' + info + ' -> rax=' + hx(c.rax)); nline++;
  }
  if (rip === V.find) {
    say('FindFile type=' + hx(c.rcx & 0xffn) + ' fv=' + hx(c.rdx) + ' *fh=' + rd(Number(c.r8))); nline++;
  } else if (rip === V.gfs) {
    const hdr = Number(c.rdx);
    one.set(Number(eng.mem.readPtr(Number(c.rsp))), 'GFS(pol=' + hx(c.rcx & 0xffn) + ',hdr=' + hx(hdr) + ',st=' + hx(eng.mem.readU8(hdr + 0x17)) + ')');
  } else if (rip === V.cks) {
    const hdr = Number(c.rcx);
    one.set(Number(eng.mem.readPtr(Number(c.rsp))), 'CKS(hdr=' + hx(hdr) + ',' + g(hdr, 24) + ')');
  } else if (rip === V.loc) {
    one.set(Number(eng.mem.readPtr(Number(c.rsp))), 'LocatePpi(guid=' + g(Number(c.rcx), 8) + '…)');
    const pppi = Number(c.r9);
    one.set(Number(eng.mem.readPtr(Number(c.rsp))) + 1, '@r9=' + hx(pppi));
    const lp = Number(eng.mem.readPtr(0x1013000000 + 8));
    say('LocatePpi guid=[' + g(Number(c.rcx), 16) + '] inst=' + hx(c.rdx) + ' pPpi=' + hx(c.r9) + ' magicList=' + hx(lp));
    for (let i = 0; i < 4 && lp; i++) {
      const d = lp + i * 0x18;
      const fl = eng.mem.readU64(d);
      const gp = Number(eng.mem.readPtr(d + 8));
      let gb = '?';
      try { gb = g(gp, 16); } catch (e) {}
      say('  desc[' + i + '] flags=' + hx(fl) + ' guidPtr=' + hx(gp) + ' guid=[' + gb + '] ppi=' + hx(eng.mem.readPtr(d + 0x10)));
    }
    nline += 5;
  } else if (rip === V.cmp) {
    const a = Number(c.rcx), b = Number(c.rdx);
    one.set(Number(eng.mem.readPtr(Number(c.rsp))), 'CmpG(' + g(a, 16) + ' vs ' + g(b, 16) + ')');
    nline++;
  }
  return false;
};
const r = eng.run(600000);
say('STOP ' + r.reason + ' instr=' + r.total);
const mem = eng.mem;
const secBase = Number(eng.sec.imageBase);
say('FD@0 guest: ' + g(0x102000000 + 0x78, 24) + ' file: ' + Buffer.from(fd.subarray(0x78, 0x78 + 24)).toString('hex'));
say('ring tail: ' + ring.slice(-45).map((a) => {
  const sym = eng.syms ? (eng.syms[(a - secBase) >>> 0] || '') : '';
  return (a - secBase).toString(16) + (sym ? '<' + sym + '>' : '');
}).join(' '));
fs.writeFileSync(path.join(root, '..', 'temp', 'dbg-ffs2.txt'), out.join('\n'), 'utf8');
console.log('lines ' + out.length + ' -> temp/dbg-ffs2.txt');
