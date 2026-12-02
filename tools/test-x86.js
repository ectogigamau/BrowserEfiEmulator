/* tools/test-x86.js — проверка js/x86.js (интерпретатор x86-64).
 * Использование: node tools/test-x86.js [FdFile] [reportFile]
 * Блоки: 1) целочисленная АЛУ и флаги  2) сдвиги/битовые  3) переходы/стек
 *         4) строки rep  5) SSE/SSE2 packed  6) SSE2 float  7) хуки IN/OUT/CPUID
 *         8) прогон реального PeiCore из FV_RECOVERY.fd
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const fdPath = process.argv[2];
const reportPath = process.argv[3] || path.join(__dirname, 'test-x86-report.txt');

const root = path.join(__dirname, '..');
const ctx = { console, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView,
  Math, JSON, Set, Map, Error, BigInt, BigInt64Array, BigUint64Array, Int32Array,
  Float32Array, Float64Array, Infinity };
vm.createContext(ctx);
for (const f of ['js/constants-data.js', 'js/guids.js', 'js/guids-data.js',
  'js/lzma.js', 'js/tiano.js', 'js/fv.js', 'js/memory.js', 'js/pe.js', 'js/x86.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const Memory = vm.runInContext('Memory', ctx), Pe = ctx.Pe, Fv = ctx.Fv, X86 = ctx.X86;

const out = [];
let fails = 0, passes = 0;
function say(s) { out.push(s); }
function check(name, cond, extra) {
  if (cond) { passes++; say('  [OK]   ' + name); }
  else { fails++; say('  [FAIL] ' + name + (extra ? '   -> ' + extra : '')); }
}
const hx = (v) => BigInt.asUintN(64, BigInt(v)).toString(16).padStart(16, '0');

/* ------------------------- микро-ассемблер (байты) ------------------------ */
const RAX = 0, RCX = 1, RDX = 2, RBX = 3, RSP = 4, RBP = 5, RSI = 6, RDI = 7;
function ba(...a) { return a.flat(9); }                 // конкатенация массивов байтов
function u64a(v) { const d = new DataView(new ArrayBuffer(8)); d.setBigUint64(0, BigInt(v), true);
  return [...new Uint8Array(d.buffer)]; }
function i32a(v) { const d = new DataView(new ArrayBuffer(4)); d.setInt32(0, v | 0, true);
  return [...new Uint8Array(d.buffer)]; }
function f64a(v) { const d = new DataView(new ArrayBuffer(8)); d.setFloat64(0, v, true);
  return [...new Uint8Array(d.buffer)]; }
function f32a(v) { const d = new DataView(new ArrayBuffer(4)); d.setFloat32(0, v, true);
  return [...new Uint8Array(d.buffer)]; }
const movabs = (r, v) => [0x48, 0xb8 + r, ...u64a(v)];           // mov r64, imm64
const movi = (r, imm) => [0x48, 0xc7, 0xc0 + r, ...i32a(imm)];   // mov r64, imm32(se)
const movrr = (d, s) => [0x48, 0x89, 0xc0 | (s << 3) | d];       // mov r64 dst, r64 src
const aluRr = (op, d, s) => [0x48, op, 0xc0 | (s << 3) | d];     // 01 add|09 or|21 and|29 sub|31 xor|3b cmp
const aluRm = (op, d, rm) => [0x48, op, 0x05, ...i32a(d)];       // rax, imm32 (op+5)

/* ModRM: [base + index*scale + disp] с base=RDI и т.п. */
function modrmMem(base, disp, index = -1, scale = 0) {
  const mod = disp === 0 && (base & 7) !== 5 ? 0 : (disp > -128 && disp < 128 ? 1 : 2);
  const sib = index < 0 ? null : (scale === 8 ? 3 : scale === 4 ? 2 : scale === 2 ? 1 : 0);
  const bytes = [];
  if (sib === null) {
    bytes.push((mod << 6) | (base & 7));
    if ((mod === 0) && (base & 7) === 5) bytes.push(0, 0, 0, 0);
  } else {
    bytes.push((mod << 6) | 4, (sib << 6) | ((index & 7) << 3) | (base & 7));
  }
  if (mod === 1) bytes.push(disp & 0xff);
  else if (mod === 2) bytes.push(...i32a(disp));
  return bytes;
}
const X0 = 0, X1 = 1, X2 = 2, X3 = 3, X4 = 4, X5 = 5;
/** SSE: pre + opcode(1..2) + modrm c=reg, rm=reg */
function sseRr(pre, opc, d, s) { return [...pre, ...opc, 0xc0 | (d << 3) | s]; }
/** SSE: pre + opcode + modrm c=reg, rm=[rax+disp] */
function sseRm(pre, opc, d, disp) {
  const mod = disp === 0 ? 0 : (disp > -128 && disp < 128 ? 1 : 2);
  const b = [...pre, ...opc, (mod << 6) | (RAX & 7)];
  if (mod === 1) b.push(disp & 0xff); else if (mod === 2) b.push(...i32a(disp));
  return b;
}

/* ------------------------------ каркас запуска ---------------------------- */
const CODE = 0x1000000, CODE_SZ = 0x10000;
const DATA = 0x2000000, DATA_SZ = 0x10000;
const STACK = 0x3000000, STACK_SZ = 0x10000;

function exec(codeBytes, opts = {}) {
  const mem = new Memory();
  mem.addRegion(CODE, CODE_SZ, 'code');
  mem.addRegion(DATA, DATA_SZ, 'data');
  mem.addRegion(STACK, STACK_SZ, 'stack');
  mem.ensure(CODE, CODE_SZ); mem.ensure(DATA, DATA_SZ); mem.ensure(STACK, STACK_SZ);
  const code = codeBytes.slice();
  if (!opts.noHlt) code.push(0xF4);                     // HLT — точка остановки
  mem.writeBytes(CODE, new ctx.Uint8Array(code));
  if (opts.data) mem.writeBytes(DATA, new ctx.Uint8Array(opts.data));
  const ioLog = [];
  const hooks = Object.assign({
    io: (port, size, v, w) => { ioLog.push({ port, size, v, w }); return w ? undefined : 0xabn; },
    cpuid: (cpu) => { if (opts.cpuid) opts.cpuid(cpu); },
    rdtsc: () => 0x1234,
  }, opts.hooks || {});
  const cpu = new X86.Cpu(mem, { hooks });
  cpu.rip = BigInt(CODE);
  cpu.r[4] = BigInt(STACK + STACK_SZ - 0x100);
  if (opts.regs) for (const k in opts.regs) cpu.setG(REGIDX[k], BigInt(opts.regs[k]));
  let res;
  try { res = cpu.run(opts.max || 500000); }
  catch (e) { res = { reason: 'throw:' + e.name, error: e, rip: cpu.rip }; }
  return { cpu, mem, res, ioLog };
}
const REGIDX = { rax: 0, rcx: 1, rdx: 2, rbx: 3, rsp: 4, rbp: 5, rsi: 6, rdi: 7,
  r8: 8, r9: 9, r10: 10, r11: 11, r12: 12, r13: 13, r14: 14, r15: 15 };

/* =========================== 1. Целочисленная АЛУ ========================= */
say('== 1. Целочисленная АЛУ, флаги ==');
{
  let t = exec(ba(movabs(RAX, 0x1122334455667788n), [0x48, 0x83, 0xc0, 0x01]));   // add rax,1
  check('MOVABS + ADD r64,imm8', t.cpu.r[0] === 0x1122334455667789n, hx(t.cpu.r[0]));

  t = exec(ba(movi(RAX, 5), [0x48, 0x83, 0xe8, 0x07]));                            // sub rax,7
  check('SUB: заём/знак', t.cpu.r[0] === 0xfffffffffffffffen && t.cpu.flags.cf === 1 &&
        t.cpu.flags.sf === 1 && t.cpu.flags.of === 0, hx(t.cpu.r[0]) + ' cf=' + t.cpu.flags.cf);

  t = exec(ba(movabs(RAX, 0xffffffffffffffffn), [0x48, 0x83, 0xc0, 0x01]));
  check('ADD переполнение: ZF=1 CF=1', t.cpu.r[0] === 0n && t.cpu.flags.zf === 1 && t.cpu.flags.cf === 1);

  t = exec(ba(movabs(RAX, 0x100000000n), movabs(RCX, 3),
              [0x48, 0x0f, 0xaf, 0xc1]));                                            // imul rax,rcx
  check('IMUL r64,r64', t.cpu.r[0] === 0x300000000n, hx(t.cpu.r[0]));

  t = exec(ba(movabs(RAX, 10), [0x48, 0x6b, 0xc0, 0xfb]));                           // imul rax,rax,-5
  check('IMUL r64,r/m64,imm8 (-5)', t.cpu.r[0] === 0xffffffffffffffcen, hx(t.cpu.r[0]));

  t = exec(ba(movabs(RAX, 0x100000000n), [0x48, 0xf7, 0xe1]), { regs: { rcx: 0x100000000n } }); // mul rcx
  check('MUL r64 -> rdx:rax', t.cpu.r[2] === 1n && t.cpu.r[0] === 0n, hx(t.cpu.r[2]) + ':' + hx(t.cpu.r[0]));

  t = exec(ba([0x48, 0x31, 0xd2], movabs(RAX, 0xffffffffffffffffn), movabs(RCX, 3),
              [0x48, 0xf7, 0xf1]));                                                  // div rcx
  check('DIV r64 (quot/rem)', t.cpu.r[0] === 0x5555555555555555n && t.cpu.r[2] === 0n,
        hx(t.cpu.r[0]) + ' rem=' + hx(t.cpu.r[2]));

  t = exec(ba([0x48, 0x31, 0xd2], movabs(RAX, 100), movabs(RCX, 7),
              [0x48, 0xf7, 0xf1]));                                                  // 100 / 7
  check('DIV r64 (100/7)', t.cpu.r[0] === 14n && t.cpu.r[2] === 2n,
        hx(t.cpu.r[0]) + ' rem=' + hx(t.cpu.r[2]));

  t = exec(ba(movi(RAX, -9), movi(RCX, 2), [0x48, 0x99], [0x48, 0xf7, 0xf9]));      // cqo; idiv rcx
  check('CQO + IDIV (-9/2)', t.cpu.r[0] === 0xfffffffffffffffcn && t.cpu.r[2] === 0xffffffffffffffffn,
        hx(t.cpu.r[0]) + ' rem=' + hx(t.cpu.r[2]));

  t = exec(ba(movabs(RAX, 0xffffffffffffffffn), [0x05, 0x01, 0x00, 0x00, 0x00]));   // add eax,1
  check('32-битная операция обнуляет старшие 32',
        t.cpu.r[0] === 0n && t.cpu.flags.zf === 1 && t.cpu.flags.cf === 1, hx(t.cpu.r[0]) + ' cf=' + t.cpu.flags.cf);

  t = exec([0xb0, 0x0f, 0x04, 0x01]);                                                // mov al,0x0f; add al,1
  check('ADD al: AF=1 PF=0 (0x10 нечётная)', t.cpu.r[0] === 0x10n && t.cpu.flags.af === 1 && t.cpu.flags.pf === 0,
        'al=' + hx(t.cpu.r[0]) + ' af=' + t.cpu.flags.af + ' pf=' + t.cpu.flags.pf);

  t = exec(ba(movabs(RAX, 1), [0x48, 0xf7, 0xd8]));                                  // neg rax
  check('NEG r64', t.cpu.r[0] === 0xffffffffffffffffn && t.cpu.flags.cf === 1);
  t = exec(ba(movabs(RAX, 0x0fn), [0x48, 0xf7, 0xd0]));                              // not rax
  check('NOT r64', t.cpu.r[0] === 0xfffffffffffffff0n);

  /* cmp rax,[rip+disp32]: данные лежат в области DATA, смещение от конца инструкции. */
  const RIPDISP = DATA - (CODE + 10 + 7);
  t = exec(ba(movabs(RAX, 5), [0x48, 0x3b, 0x05, ...i32a(RIPDISP)]), { data: u64a(5) });
  check('CMP rax,[rip] -> ZF=1', t.cpu.flags.zf === 1 && t.cpu.r[0] === 5n,
        'zf=' + t.cpu.flags.zf + ' rax=' + hx(t.cpu.r[0]));
  t = exec(ba(movabs(RAX, 6), [0x48, 0x8d, 0x05, ...i32a(RIPDISP)]));                // lea rax,[rip+disp]
  check('LEA rax,[rip] -> адрес данных', t.cpu.r[0] === BigInt(DATA), hx(t.cpu.r[0]));

  /* MOV c, r/m и MOV r/m, c через 8/16/32-бит с усечением */
  t = exec(ba(movabs(RCX, 0x1234567890abcdefn), [0x0f, 0xb6, 0xc1]));                // movzx eax,cl
  check('MOVZX r32,r8', t.cpu.r[0] === 0xefn, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RCX, 0x1234567890abcdefn), [0x0f, 0xb7, 0xc1]));                // movzx eax,cx
  check('MOVZX r32,r16', t.cpu.r[0] === 0xcdefn, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RCX, 0x1122334455668788n), [0x0f, 0xbf, 0xc1]));                // movsx eax,cx (0x8788)
  check('MOVSX r32,r16', t.cpu.r[0] === 0xffff8788n, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RCX, 0x1122334455668788n), [0x0f, 0xbe, 0xc1]));                // movsx eax,cl (0x88)
  check('MOVSX r32,r8', t.cpu.r[0] === 0xffffff88n, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RCX, 0x1234567890abcdefn), [0x0f, 0xb6, 0xd1]));                // movzx dx,cl
  check('MOVZX r16,r8', t.cpu.r[2] === 0xefn, hx(t.cpu.r[2]));
  t = exec(ba(movi(RCX, 0x12345678), [0x63, 0xc1]));                                 // movsxd rax,ecx
  check('MOVSXD r64,r32 (+)', t.cpu.r[0] === 0x12345678n, hx(t.cpu.r[0]));
  t = exec(ba(movi(RCX, -1), [0x63, 0xc1]));                                         // movsxd rax,ecx
  check('MOVSXD r64,r32 (-)', t.cpu.r[0] === 0xffffffffffffffffn, hx(t.cpu.r[0]));

  /* CBW/CWDE/CDQE — результат всегда в RAX, старшие разряды расширяются знаком */
  t = exec(ba(movabs(RAX, 0x1234567890abcdefn), [0x66, 0x98]));                      // cbw (AL=0xef<0)
  check('CBW: AL=0xef -> AX=0xffef, старшие сохранены',
        t.cpu.r[0] === 0x1234567890abffefn, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RAX, 0xdeadbeef00008788n), [0x66, 0x98]));                      // cbw (AL>0x7f)
  check('CBW: AL=0x88 -> AX=0xff88', t.cpu.r[0] === 0xdeadbeef0000ff88n, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RAX, 0x1234567890abcdefn), [0x98]));                            // cwde
  check('CWDE: EAX := sext(AX), старшие 32 обнулены',
        t.cpu.r[0] === 0xffffcdefn, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RAX, 0x1234567800001234n), [0x98]));                            // cwde (AX<0x8000)
  check('CWDE: AX=0x1234 -> EAX=0x00001234', t.cpu.r[0] === 0x1234n, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RAX, 0x000000080000000an), [0x48, 0x98]));                      // cdqe — мусор в старших 32
  check('CDQE: мусор в старших 32 обнуляется', t.cpu.r[0] === 0xan, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RAX, 0x12345678fffffffbn), [0x48, 0x98]));                      // cdqe (EAX<0)
  check('CDQE: EAX=-5 -> RAX=-5', t.cpu.r[0] === 0xfffffffffffffffbn, hx(t.cpu.r[0]));

  /* MOV с 8-битными high-регистрами (AH) и REX.B (r8b..r15b) */
  t = exec(ba(movabs(RAX, 0x1234n), [0x8a, 0xec]));                                  // mov ch,ah (reg=5,rm=4)
  check('MOV ch,ah (high-регистры)', ((t.cpu.r[1] >> 8n) & 0xffn) === 0x12n, hx(t.cpu.r[1]));
  t = exec(ba([0x41, 0xb0, 0x7f]));                                                  // mov r8b,0x7f
  check('MOV r8b,imm8 (REX.B)', t.cpu.r[8] === 0x7fn, hx(t.cpu.r[8]));

  /* XCHG, XADD, CMPXCHG */
  t = exec(ba(movabs(RAX, 0xaaaan), movabs(RCX, 0xbbbbn), [0x48, 0x87, 0xc1]));       // xchg rax,rcx
  check('XCHG r64,r64', t.cpu.r[0] === 0xbbbbn && t.cpu.r[1] === 0xaaaan);
  t = exec(ba(movabs(RCX, 5), movabs(RAX, 7), [0x48, 0x0f, 0xc1, 0xc1]));             // xadd rcx,rax
  check('XADD rcx,rax', t.cpu.r[1] === 12n && t.cpu.r[0] === 5n && t.cpu.flags.zf === 0,
        'rax=' + hx(t.cpu.r[0]) + ' rcx=' + hx(t.cpu.r[1]));
  t = exec(ba(movabs(RAX, 5), movabs(RCX, 5), movabs(RDX, 9), [0x48, 0x0f, 0xb1, 0xd1])); // cmpxchg rcx,rdx
  check('CMPXCHG успех', t.cpu.r[1] === 9n && t.cpu.flags.zf === 1, hx(t.cpu.r[1]));
  t = exec(ba(movabs(RAX, 4), movabs(RCX, 5), movabs(RDX, 9), [0x48, 0x0f, 0xb1, 0xd1]));
  check('CMPXCHG неуспех (rax:=dst)', t.cpu.r[1] === 5n && t.cpu.r[0] === 5n && t.cpu.flags.zf === 0);
}

/* ============ 7b. Новые инструкции: битовые, системные, SSSE3/SSE4 ========= */
say('== 7b. Новые инструкции (BSF/BSR/TZCNT/LZCNT/POPCNT, ENTER, 0F38/0F3A) ==');
{
  /* BSF/BSR — корректные опкоды: 0F BC=BSF, 0F BD=BSR */
  let t = exec(ba(movabs(RCX, 0x18), [0x48, 0x0f, 0xbc, 0xc1]));         // bsf rax,rcx
  check('BSF (0F BC)', t.cpu.r[0] === 3n && t.cpu.flags.zf === 0, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RCX, 0x18), [0x48, 0x0f, 0xbd, 0xc1]));             // bsr rax,rcx
  check('BSR (0F BD)', t.cpu.r[0] === 4n && t.cpu.flags.zf === 0, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RCX, 0), [0x48, 0x0f, 0xbc, 0xc1]));                // bsf src=0
  check('BSF src=0: zf=1', t.cpu.flags.zf === 1);

  /* TZCNT / LZCNT (F3) */
  t = exec(ba(movabs(RCX, 0x18), [0xf3, 0x48, 0x0f, 0xbc, 0xc1]));       // tzcnt rax,rcx
  check('TZCNT', t.cpu.r[0] === 3n && t.cpu.flags.zf === 0, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RCX, 0), [0xf3, 0x48, 0x0f, 0xbc, 0xc1]));
  check('TZCNT src=0: dst=64, zf=cf=1',
        t.cpu.r[0] === 64n && t.cpu.flags.zf === 1 && t.cpu.flags.cf === 1, hx(t.cpu.r[0]));
  t = exec(ba(movabs(RCX, 1), [0xf3, 0x48, 0x0f, 0xbd, 0xc1]));          // lzcnt rax,rcx
  check('LZCNT', t.cpu.r[0] === 63n && t.cpu.flags.cf === 0, hx(t.cpu.r[0]));

  /* POPCNT (F3 0F B8) */
  t = exec(ba(movabs(RCX, 0xff00), [0xf3, 0x48, 0x0f, 0xb8, 0xc1]));     // popcnt rax,rcx
  check('POPCNT (F3 0F B8)', t.cpu.r[0] === 8n && t.cpu.flags.zf === 0, hx(t.cpu.r[0]));

  /* LDMXCSR / STMXCSR */
  t = exec([0x0f, 0xae, 0x17], { regs: { rdi: DATA },
        data: [...new Uint8Array(new Uint32Array([0x1fa0]).buffer)] });  // ldmxcsr [rdi]
  check('LDMXCSR', t.cpu.mxcsr === 0x1fa0, 'mxcsr=0x' + (t.cpu.mxcsr || 0).toString(16));
  t = exec([0x0f, 0xae, 0x1f], { regs: { rdi: DATA } });                 // stmxcsr [rdi]
  check('STMXCSR', t.mem.readU32(DATA) === 0x1f80, '0x' + t.mem.readU32(DATA).toString(16));

  /* FXSAVE / FXRSTOR: xmm0 + MXCSR через память 512B области (rsi=DATA+0x100) */
  const fxs = [movabs(RDI, DATA), movabs(RSI, DATA + 0x100), movabs(RBX, DATA + 0x200),
    [0xf3, 0x0f, 0x6f, 0x07],                                            // movdqu xmm0,[rdi]
    [0x0f, 0xae, 0x57, 0x20],                                            // ldmxcsr [rdi+0x20] (0x1f82)
    [0x0f, 0xae, 0x06],                                                  // fxsave [rsi]
    [0x0f, 0x57, 0xc0],                                                  // xorps xmm0,xmm0
    [0x0f, 0xae, 0x57, 0x28],                                            // ldmxcsr [rdi+0x28] (0x1f80)
    [0x0f, 0xae, 0x0e],                                                  // fxrstor [rsi]
    [0xf3, 0x0f, 0x7f, 0x03]];                                           // movdqu [rbx],xmm0
  t = exec(ba(...fxs), { data: [...Array.from({ length: 16 }, (_, i) => 0xa0 + i),
    ...new Array(16).fill(0), 0x82, 0x1f, 0, 0, 0x80, 0x1f, 0, 0] });
  let fxOk = true;
  for (let i = 0; i < 16; i++) if (t.mem.readU8(DATA + 0x200 + i) !== 0xa0 + i) fxOk = false;
  check('FXSAVE/FXRSTOR: xmm0 через память', fxOk && t.res.reason === 'hlt',
        'byte0=' + t.mem.readU8(DATA + 0x200).toString(16) + ' reason=' + t.res.reason);
  check('FXRSTOR восстанавливает MXCSR', t.cpu.mxcsr === 0x1f82, 'mxcsr=0x' + t.cpu.mxcsr.toString(16));
  check('FXSAVE заголовок (FCW/MXCSR/MASK)',
        t.mem.readU16(DATA + 0x100) === 0x37f && t.mem.readU32(DATA + 0x118) === 0x1f82 &&
        t.mem.readU32(DATA + 0x11c) === 0xffff && t.mem.readU32(DATA + 0x120) === 0,
        'fcw=0x' + t.mem.readU16(DATA + 0x100).toString(16) +
        ' mxcsr=0x' + t.mem.readU32(DATA + 0x118).toString(16));

  /* IRETQ: кадр {rip, cs, rflags, rsp, ss}; rsp обязан стать РАВНО сохранённому —
     чтение SS не должно сдвигать уже восстановленный rsp (баг +8, найден на OVMF-буте) */
  {
    const mem2 = new Memory();
    mem2.addRegion(CODE, CODE_SZ, 'code'); mem2.addRegion(DATA, DATA_SZ, 'data');
    mem2.addRegion(STACK, STACK_SZ, 'stack');
    mem2.ensure(CODE, CODE_SZ); mem2.ensure(DATA, DATA_SZ); mem2.ensure(STACK, STACK_SZ);
    mem2.writeBytes(CODE, new ctx.Uint8Array([0x48, 0xcf, 0xf4]));   // iretq; hlt
    const f = DATA, newRsp = DATA + 0x400;
    mem2.writeU64(f, BigInt(CODE + 2));                              // rip -> hlt
    mem2.writeU64(f + 8, 0x38n);                                     // cs
    mem2.writeU64(f + 16, 0x202n);                                   // rflags: IF=1
    mem2.writeU64(f + 24, BigInt(newRsp));                           // rsp
    mem2.writeU64(f + 32, 0x18n);                                    // ss
    const cpu2 = new X86.Cpu(mem2, { hooks: { io: () => 0n, cpuid: () => {}, rdtsc: () => 0n } });
    cpu2.rip = BigInt(CODE); cpu2.rsp = BigInt(f);
    let r2;
    try { r2 = cpu2.run(1000); } catch (e) { r2 = { reason: 'throw:' + e.message }; }
    check('IRETQ: rsp == сохранённому (не +8), IF восстановлен',
          r2.reason === 'hlt' && cpu2.rsp === BigInt(newRsp) && cpu2.flags.if === 1,
          'rsp=0x' + cpu2.rsp.toString(16) + ' want=0x' + newRsp.toString(16) + ' if=' + cpu2.flags.if);
  }

  /* WBINVD + XGETBV — NOP-подобные, не кидают */
  t = exec(ba([0x0f, 0x09], [0x0f, 0x01, 0xd0]));
  check('WBINVD + XGETBV', t.res.reason === 'hlt' && t.cpu.r[0] === 3n, hx(t.cpu.r[0]) + ' ' + t.res.reason);

  /* ENTER imm16,0: push rbp; rbp=rsp=SP0-8-alloc */
  t = exec(ba([0xc8, 0x08, 0x00, 0x00]));
  const sp0 = BigInt(STACK + STACK_SZ - 0x100);
  check('ENTER 8,0', t.cpu.r[5] === sp0 - 16n && t.cpu.r[4] === sp0 - 16n,
        'rbp=' + hx(t.cpu.r[5]) + ' rsp=' + hx(t.cpu.r[4]));

  /* MOVBE r64, m64 */
  t = exec(ba([0x48, 0x0f, 0x38, 0xf1, 0x07]),
        { regs: { rdi: DATA }, data: [1, 2, 3, 4, 5, 6, 7, 8] });
  check('MOVBE r64,m64', t.cpu.r[0] === 0x0807060504030201n, hx(t.cpu.r[0]));

  /* CRC32 (Castagnoli): контрольный вектор "123456789" -> 0xE3069283 */
  let cseq = [movi(RAX, 0), movabs(RSI, DATA), [0xf2, 0x0f, 0x38, 0xf0, 0x06]];
  for (let k = 1; k < 9; k++) cseq.push([0xf2, 0x0f, 0x38, 0xf0, 0x46, k]);
  t = exec(ba(...cseq), { data: [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39] });
  check('CRC32C("123456789")', t.cpu.r[0] === 0xe3069283n, hx(t.cpu.r[0]));

  /* PSHUFB: xmm1=0..15, ctrl=[1,0x80,2,0...] */
  t = exec(ba([0xf3, 0x0f, 0x6f, 0x0f],                                  // movdqu xmm1,[rdi]
              [0xf3, 0x0f, 0x6f, 0x16],                                  // movdqu xmm2,[rsi]
              [0x66, 0x0f, 0x38, 0x00, 0xca],                            // pshufb xmm1,xmm2
              [0xf3, 0x0f, 0x7f, 0x0f]),                                 // movdqu [rdi],xmm1
        { regs: { rdi: DATA, rsi: DATA + 16 },
          data: [...Array(16).keys(), 1, 0x80, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] });
  check('PSHUFB', t.mem.readU8(DATA) === 1 && t.mem.readU8(DATA + 1) === 0 &&
        t.mem.readU8(DATA + 2) === 2 && t.mem.readU8(DATA + 3) === 0);

  /* PALIGNR xmm1,xmm2,8 -> байты 8..23 */
  t = exec(ba([0xf3, 0x0f, 0x6f, 0x0f], [0xf3, 0x0f, 0x6f, 0x16],
              [0x66, 0x0f, 0x3a, 0x0f, 0xca, 8],
              [0xf3, 0x0f, 0x7f, 0x0f]),
        { regs: { rdi: DATA, rsi: DATA + 16 },
          data: [...Array(32).keys()] });
  check('PALIGNR imm=8', t.mem.readU8(DATA) === 8 && t.mem.readU8(DATA + 15) === 23,
        'b0=' + t.mem.readU8(DATA) + ' b15=' + t.mem.readU8(DATA + 15));

  /* PTEST: src1=0xff.., src2=0x0f.. -> zf=0, cf=1 */
  t = exec(ba([0xf3, 0x0f, 0x6f, 0x0f], [0xf3, 0x0f, 0x6f, 0x16],
              [0x66, 0x0f, 0x38, 0x17, 0xca]),
        { regs: { rdi: DATA, rsi: DATA + 16 },
          data: [...new Array(16).fill(0xff), ...new Array(16).fill(0x0f)] });
  check('PTEST zf=0 cf=1', t.cpu.flags.zf === 0 && t.cpu.flags.cf === 1,
        'zf=' + t.cpu.flags.zf + ' cf=' + t.cpu.flags.cf);

  /* PMOVSXWD xmm1,xmm2: слова -1,-32768,1,0 -> даблы */
  t = exec(ba([0xf3, 0x0f, 0x6f, 0x16],                                  // movdqu xmm2,[rsi]
              [0x66, 0x0f, 0x38, 0x23, 0xca]),                           // pmovsxwd xmm1,xmm2
        { regs: { rsi: DATA }, data: [0xff, 0xff, 0x00, 0x80, 1, 0, 0, 0] });
  check('PMOVSXWD', t.cpu.xmm[1].dv.getInt32(0, true) === -1 &&
        t.cpu.xmm[1].dv.getInt32(4, true) === -32768 &&
        t.cpu.xmm[1].dv.getInt32(8, true) === 1 && t.cpu.xmm[1].dv.getInt32(12, true) === 0);

  /* PMOVZXBW xmm1,xmm2: байты 0xff,0x7f -> беззнаковые слова */
  t = exec(ba([0xf3, 0x0f, 0x6f, 0x16],                                  // movdqu xmm2,[rsi]
              [0x66, 0x0f, 0x38, 0x30, 0xca]),                           // pmovzxbw xmm1,xmm2
        { regs: { rsi: DATA }, data: [0xff, 0x7f] });
  check('PMOVZXBW', t.cpu.xmm[1].dv.getUint16(0, true) === 255 &&
        t.cpu.xmm[1].dv.getUint16(2, true) === 127);

  /* ROUNDSD (nearest, ties away): -1.5 -> -2.0 */
  t = exec(ba([0xf2, 0x0f, 0x10, 0x0f],                                  // movsd xmm1,[rdi]
              [0x66, 0x0f, 0x3a, 0x0b, 0xc9, 0x00],                      // roundsd xmm1,xmm1,0
              [0xf2, 0x0f, 0x11, 0x0f]),                                 // movsd [rdi],xmm1
        { regs: { rdi: DATA }, data: f64a(-1.5) });
  { const bs = t.mem.readBytes(DATA, 8);
    const got = new DataView(bs.buffer, bs.byteOffset, 8).getFloat64(0, true);
    check('ROUNDSD -1.5 -> -2', got === -2, String(got)); }

  /* CMPXCHG16B: успех */
  t = exec(ba(movabs(RAX, 0x1111n), movabs(RDX, 0x2222n),
              movabs(RBX, 0xbbbbn), movabs(RCX, 0xccccn),
              [0x48, 0x0f, 0xc7, 0x17]),                                 // cmpxchg16b [rdi]
        { regs: { rdi: DATA }, data: [...u64a(0x1111n), ...u64a(0x2222n)] });
  check('CMPXCHG16B успех', t.cpu.flags.zf === 1 && t.mem.readU64(DATA) === 0xbbbbn &&
        t.mem.readU64(DATA + 8) === 0xccccn, 'zf=' + t.cpu.flags.zf);

  /* CMPXCHG16B: неуспех (rax:rdx := mem) */
  t = exec(ba(movabs(RAX, 0x1112n), movabs(RDX, 0x2222n),
              movabs(RBX, 0xbbbbn), movabs(RCX, 0xccccn),
              [0x48, 0x0f, 0xc7, 0x17]),
        { regs: { rdi: DATA }, data: [...u64a(0x1111n), ...u64a(0x2222n)] });
  check('CMPXCHG16B неуспех', t.cpu.flags.zf === 0 && t.cpu.r[0] === 0x1111n &&
        t.cpu.r[2] === 0x2222n && t.mem.readU64(DATA) === 0x1111n,
        'zf=' + t.cpu.flags.zf + ' rax=' + hx(t.cpu.r[0]));

  /* BLENDPS imm=0b0100: dword2 из src */
  t = exec(ba([0xf3, 0x0f, 0x6f, 0x0f], [0xf3, 0x0f, 0x6f, 0x16],
              [0x66, 0x0f, 0x3a, 0x0c, 0xca, 0x04]),                     // blendps xmm1,xmm2,4
        { regs: { rdi: DATA, rsi: DATA + 16 },
          data: [...new Array(16).fill(0x11), ...new Array(16).fill(0x22)] });
  check('BLENDPS mask=4', t.cpu.xmm[1].u8[8] === 0x22 && t.cpu.xmm[1].u8[0] === 0x11 &&
        t.cpu.xmm[1].u8[12] === 0x11);

  /* PEXTRD / PINSRD */
  t = exec(ba([0xf3, 0x0f, 0x6f, 0x0f],                                  // movdqu xmm1,[rdi]
              [0x66, 0x0f, 0x3a, 0x16, 0xc8, 2],                         // pextrd eax,xmm1,2
              [0x66, 0x0f, 0x3a, 0x22, 0xc8, 3]),                        // pinsrd xmm1,eax,3
        { regs: { rdi: DATA }, data: [1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0] });
  check('PEXTRD/PINSRD', t.cpu.r[0] === 3n && t.cpu.xmm[1].dv.getUint32(12, true) === 3,
        'eax=' + hx(t.cpu.r[0]));
}

/* ====== 1c. Корректность: DIV r8 (AH:AL), OF у INC/DEC, ширина IN/OUT, ==== */
/* ======      IF (sti/cli/pushfq), флаги CMPXCHG как от CMP                ====== */
say('== 1c. Корректность: DIV r8 / INC-DEC OF / IN-OUT width / IF / CMPXCHG ==');
{
  /* DIV r/m8: делимое AX = AH:AL (не DL!), частное AL, остаток AH, RDX не трогается */
  let t = exec(ba(movabs(RAX, 0x0264), movabs(RDX, 0x0900), movabs(RCX, 10), [0xf6, 0xf1]));
  check('DIV r8: AX=AH:AL -> AL=61, AH=2, RDX целое',
        (t.cpu.r[0] & 0xffn) === 0x3dn && ((t.cpu.r[0] >> 8n) & 0xffn) === 2n &&
        t.cpu.r[2] === 0x900n, 'rax=' + hx(t.cpu.r[0]) + ' rdx=' + hx(t.cpu.r[2]));

  /* IDIV r8: -6 / 4 = -1 ост. -2 -> AL=0xFF, AH=0xFE */
  t = exec(ba(movabs(RAX, 0xfffa), movabs(RCX, 4), [0xf6, 0xf9]));
  check('IDIV r8: (-6)/4 -> AL=FF, AH=FE', t.cpu.r[0] === 0xfeffn, hx(t.cpu.r[0]));

  /* INC/DEC: OF при переходе знака */
  t = exec(ba(movabs(RAX, 0x7fffffffffffffffn), [0x48, 0xff, 0xc0]));        // inc rax
  check('INC +MAX -> -MIN: OF=1',
        t.cpu.r[0] === 0x8000000000000000n && t.cpu.flags.of === 1 && t.cpu.flags.sf === 1,
        'of=' + t.cpu.flags.of);
  t = exec(ba(movabs(RAX, 0xffffffffffffffffn), [0x48, 0xff, 0xc0]));        // inc rax -> 0
  check('INC -1 -> 0: OF=0, ZF=1',
        t.cpu.r[0] === 0n && t.cpu.flags.of === 0 && t.cpu.flags.zf === 1, 'of=' + t.cpu.flags.of);
  t = exec(ba(movabs(RAX, 0x8000000000000000n), [0x48, 0xff, 0xc8]));        // dec rax
  check('DEC -MIN -> +MAX: OF=1',
        t.cpu.r[0] === 0x7fffffffffffffffn && t.cpu.flags.of === 1, 'of=' + t.cpu.flags.of);
  t = exec(ba(movabs(RAX, 0), [0x48, 0xff, 0xc8]));                          // dec rax -> -1
  check('DEC 0 -> -1: OF=0', t.cpu.r[0] === 0xffffffffffffffffn && t.cpu.flags.of === 0,
        'of=' + t.cpu.flags.of);
  t = exec([0xfe, 0xc0], { regs: { rax: 0x7f } });                           // inc al
  check('INC al 0x7F -> 0x80: OF=1',
        (t.cpu.r[0] & 0xffn) === 0x80n && t.cpu.flags.of === 1, 'of=' + t.cpu.flags.of);

  /* 64-битные парные АЛУ: OF по знаку СТАРШЕГО слова (CMP/ADD). */
  t = exec(ba(movabs(RAX, 0x8000000000000000n), movabs(RCX, 1), [0x48, 0x3b, 0xc8]));  // cmp rcx, rax
  check('CMP 1 - (-2^63): OF=1 CF=1 SF=1',
        t.cpu.flags.of === 1 && t.cpu.flags.cf === 1 && t.cpu.flags.sf === 1 && t.cpu.flags.zf === 0,
        JSON.stringify(t.cpu.flags));
  t = exec(ba(movabs(RAX, 0x7fffffffffffffffn), [0x48, 0x05, 1, 0, 0, 0]));            // add rax, 1
  check('ADD +MAX + 1: OF=1 SF=1',
        t.cpu.r[0] === 0x8000000000000000n && t.cpu.flags.of === 1 && t.cpu.flags.sf === 1,
        'of=' + t.cpu.flags.of);
  t = exec(ba(movabs(RAX, 0x8000000000000000n), movabs(RCX, 0x8000000000000000n),
              [0x48, 0x01, 0xc8]));                                                    // add rax, rcx
  check('ADD -MIN + -MIN: OF=1 ZF=1',
        t.cpu.r[0] === 0n && t.cpu.flags.of === 1 && t.cpu.flags.zf === 1, 'of=' + t.cpu.flags.of);

  /* AND/OR/XOR 64-бит: SF по старшему слову (& | ^ в JS дают Int32<0). */
  t = exec(ba(movabs(RAX, 0xffffffffffffffe8n), [0x48, 0x85, 0xc0]));                 // test rax, rax
  check('TEST -24,-24: SF=1 ZF=0 PF=1',
        t.cpu.flags.sf === 1 && t.cpu.flags.zf === 0 && t.cpu.flags.pf === 1,
        JSON.stringify(t.cpu.flags));
  t = exec(ba(movabs(RAX, 0n), movabs(RCX, 0x8000000000000001n), [0x48, 0x09, 0xc8]));// or rax, rcx
  check('OR -> старший бит: SF=1 RAX=-',
        t.cpu.r[0] === 0x8000000000000001n && t.cpu.flags.sf === 1, 'rax=' + hx(t.cpu.r[0]));
  t = exec(ba(movabs(RAX, 0xffffffffffffffffn), movabs(RCX, 0xffffffffffffffffn),
              [0x48, 0x31, 0xc8]));                                                   // xor rax, rcx
  check('XOR x^x=0: ZF=1 SF=0 RAX=0',
        t.cpu.r[0] === 0n && t.cpu.flags.zf === 1 && t.cpu.flags.sf === 0, 'rax=' + hx(t.cpu.r[0]));

  /* SAR r64, c<32: знак сохраняется (Int32-дефект hi-слова). */
  t = exec(ba(movabs(RAX, 0x8000123400000000n), [0x48, 0xc1, 0xf8, 4]));              // sar rax, 4
  check('SAR -2^63+... >>4: знак сохранён',
        t.cpu.r[0] === 0xf800012340000000n && t.cpu.flags.sf === 1, 'rax=' + hx(t.cpu.r[0]));

  /* MOV r/m64, r64 регистр-в-регистр — КОПИЯ, источник не меняется (XCHG-дефект). */
  t = exec(ba(movabs(RSP, 0x10400f568n), movabs(RBP, 0xfffffffefc010000n), [0x48, 0x89, 0xe5]));
  check('MOV rbp,rsp: rbp=rsp, rsp цел',
        t.cpu.r[5] === 0x10400f568n && t.cpu.r[4] === 0x10400f568n,
        'rbp=' + hx(t.cpu.r[5]) + ' rsp=' + hx(t.cpu.r[4]));

  /* IN/OUT: hooks.io получают ширину в байтах (1/2/4/8); IN маскирует по ширине */
  const seen = [];
  t = exec(ba(movabs(RDI, DATA),
              [0xe5, 0x61],                                        // in eax, 0x61
              [0x89, 0x07],                                        // mov [rdi], eax
              [0xe4, 0x60],                                        // in al, 0x60
              [0x88, 0x47, 0x04],                                  // mov [rdi+4], al
              movabs(RDX, 0x3f8), movabs(RAX, 0xdeadbeefn),
              [0xef]),                                             // out dx, eax
    { hooks: { io: (port, width, v, w) => {
        seen.push({ port, width, v, w }); return w ? undefined : 0x112233445566n; } } });
  check('IN eax: хук width=4, результат 0x33445566',
        seen[0] && seen[0].width === 4 && t.mem.readU32(DATA) === 0x33445566,
        'width=' + (seen[0] && seen[0].width) + ' mem=0x' + t.mem.readU32(DATA).toString(16));
  check('IN al: хук width=1, AL=0x66 (маска 8 бит)',
        seen[1] && seen[1].width === 1 && t.mem.readU8(DATA + 4) === 0x66,
        'width=' + (seen[1] && seen[1].width) + ' al=0x' + t.mem.readU8(DATA + 4).toString(16));
  check('OUT dx,eax: хук width=4, значение целиком',
        seen[2] && seen[2].width === 4 && seen[2].v === 0xdeadbeefn && seen[2].w === true,
        'width=' + (seen[2] && seen[2].width) + ' v=' + (seen[2] && seen[2].v));

  /* IF: инициализирован при сбросе, CLI/STI и round-trip через pushfq/popfq */
  t = exec([0x90]);
  check('Сброс: IF=1 и в flagsValue (bit 9)',
        t.cpu.flags.if === 1 && (t.cpu.flagsValue() & 0x200) !== 0, 'if=' + t.cpu.flags.if);
  t = exec(ba([0xfa], [0xfb]));
  check('CLI затем STI: IF=1', t.cpu.flags.if === 1, 'if=' + t.cpu.flags.if);
  t = exec(ba([0xfa], [0x9c], [0xfb], [0x48, 0x9d]));   // cli; pushfq; sti; popfq
  check('PUSHFQ/POPFQ восстанавливает IF=0', t.cpu.flags.if === 0, 'if=' + t.cpu.flags.if);

  /* CMPXCHG: флаги как от CMP acc, rm — CF/PF/AF/SF по acc-rm, а не «вручную» */
  t = exec(ba(movabs(RAX, 4), movabs(RCX, 5), movabs(RDX, 9), [0x48, 0x0f, 0xb1, 0xd1]));
  check('CMPXCHG неуспех 4-5: CF=1 PF=1 SF=1 AF=1',
        t.cpu.flags.cf === 1 && t.cpu.flags.pf === 1 && t.cpu.flags.sf === 1 &&
        t.cpu.flags.af === 1 && t.cpu.flags.zf === 0,
        'cf=' + t.cpu.flags.cf + ' pf=' + t.cpu.flags.pf + ' sf=' + t.cpu.flags.sf +
        ' af=' + t.cpu.flags.af);
  t = exec(ba(movabs(RAX, 5), movabs(RCX, 5), movabs(RDX, 9), [0x48, 0x0f, 0xb1, 0xd1]));
  check('CMPXCHG успех 5-5: ZF=1 CF=0 PF=1',
        t.cpu.flags.zf === 1 && t.cpu.flags.cf === 0 && t.cpu.flags.pf === 1 &&
        t.cpu.r[1] === 9n, 'pf=' + t.cpu.flags.pf + ' rcx=' + hx(t.cpu.r[1]));
}

/* ====== 1d. LEA: эффективный адрес mod 2^64 (обёртывание ниже нуля) ======== */
/* Баг (найден на OVMF: DxeCore!CoreInternalAllocatePool): эффективный адрес
   считался Number'ом, и уходящий за ноль результат округлялся до 2^64 -> 0.
   Из-за этого lea -0xe(%rcx),%eax при rcx=4 давал 0 вместо 0xFFFFFFF6, guard
   (PoolType-14) <= 0x6ffffff1 ложно срабатывал и пул возвращал INVALID_PARAMETER. */
say('== 1d. LEA: эффективный адрес mod 2^64/2^32 (обёртывание) ==');
{
  const lea = (bytes, regs) => exec(ba(bytes, [0xc3]), { regs }).cpu.r[0];
  const LEA_CASES = [
    ['lea eax,[rcx-0xe]      rcx=4', [0x8d, 0x41, 0xf2], { rcx: 4n }, 0xfffffff6n],
    ['lea eax,[rcx+0x10]     rcx=4', [0x8d, 0x41, 0x10], { rcx: 4n }, 0x14n],
    ['lea eax,[rcx]          rcx=0x1234', [0x8d, 0x01], { rcx: 0x1234n }, 0x1234n],
    ['lea eax,[rcx-0x1]      rcx=0', [0x8d, 0x41, 0xff], { rcx: 0n }, 0xffffffffn],
    ['lea eax,[rcx-0xe]      rcx=0x100000004', [0x8d, 0x41, 0xf2], { rcx: 0x100000004n }, 0xfffffff6n],
    ['lea eax,[rcx-0x100]    rcx=0x1000', [0x8d, 0x81, ...i32a(-0x100)], { rcx: 0x1000n }, 0xf00n],
    ['lea eax,[rcx-0x10000]  rcx=0xffff', [0x8d, 0x81, ...i32a(-0x10000)], { rcx: 0xffffn }, 0xffffffffn],
    ['lea eax,[rcx-0x10000]  rcx=0', [0x8d, 0x81, ...i32a(-0x10000)], { rcx: 0n }, 0xffff0000n],
    ['lea eax,[rcx+rdx*4]    rcx=1 rdx=2', [0x8d, 0x04, 0x91], { rcx: 1n, rdx: 2n }, 9n],
    ['lea eax,[rcx+disp32]   rcx=0x10 (SIB)', [0x8d, 0x84, 0x21, ...i32a(-8)], { rcx: 0x10n }, 8n],
    ['lea eax,[rsp-0x10]     rsp=8', [0x8d, 0x44, 0x24, 0xf0], { rsp: 8n }, 0xfffffff8n],
    ['lea eax,[rbp-0x30]     rbp=0x20', [0x8d, 0x45, 0xd0], { rbp: 0x20n }, 0xfffffff0n],
    ['lea eax,[rcx*8-1]      rcx=0', [0x8d, 0x84, 0xcd, ...i32a(-1)], { rcx: 0n }, 0xffffffffn],
    ['lea eax,[rcx*8-1]      rcx=1', [0x8d, 0x84, 0xcd, ...i32a(-1)], { rcx: 1n }, 7n],
    ['lea rax,[rcx-0xe]      rcx=4', [0x48, 0x8d, 0x41, 0xf2], { rcx: 4n }, 0xfffffffffffffff6n],
    ['lea rax,[rcx-0x1]      rcx=0', [0x48, 0x8d, 0x41, 0xff], { rcx: 0n }, 0xffffffffffffffffn],
    ['lea rax,[rcx-0x10000]  rcx=0xffff', [0x48, 0x8d, 0x81, ...i32a(-0x10000)], { rcx: 0xffffn }, 0xffffffffffffffffn],
    ['lea rax,[rcx-0x10000]  rcx=0', [0x48, 0x8d, 0x81, ...i32a(-0x10000)], { rcx: 0n }, 0xffffffffffff0000n],
    ['lea rax,[rcx+rdx]      rcx=8 rdx=-1', [0x48, 0x8d, 0x04, 0x11], { rcx: 8n, rdx: 0xffffffffffffffffn }, 7n],
    ['lea rax,[rcx+rdx*8-1]  rcx=0 rdx=0', [0x48, 0x8d, 0x44, 0xf1, 0xff], { rcx: 0n, rdx: 0n }, 0xffffffffffffffffn],
    ['lea rax,[rcx-0xe]      rcx=0x100000004', [0x48, 0x8d, 0x41, 0xf2], { rcx: 0x100000004n }, 0xfffffff6n],
  ];
  for (const [name, bytes, regs, want] of LEA_CASES) {
    const got = lea(bytes, regs);
    check(name, got === want, hx(got) + ' want ' + hx(want));
  }

  /* флаги после LEA-обёртывания (cmp с участием «отрицательного» EA) */
  let t = exec(ba(movabs(RCX, 4), [0x8d, 0x41, 0xf2], [0x3d, ...i32a(0x6ffffff1)]));   // cmp eax,imm32
  check('LEA+CMP: 0xFFFFFFF6 > 0x6FFFFFF1 (беззнак.) -> CF=0',
        t.cpu.flags.cf === 0 && t.cpu.flags.zf === 0,
        'cf=' + t.cpu.flags.cf + ' zf=' + t.cpu.flags.zf);

  /* регрессия OVMF: guard CoreInternalAllocatePool — jbe берётся только для
     «плохих» PoolType (14), и НЕ берётся для EfiBootServicesData (4) */
  const guard = (poolType) => exec(ba(
    movabs(RCX, poolType),
    [0x8d, 0x41, 0xf2],                                     // lea -0xe(%rcx),%eax
    [0x3d, ...i32a(0x6ffffff1)],                            // cmp  eax,0x6ffffff1
    [0x76, 0x04],                                           // jbe  bad
    [0xb0, 0x01],                                           // ok:  mov al,1
    [0xeb, 0x02],                                           //      jmp end
    [0xb0, 0x02]                                            // bad: mov al,2
  )).cpu.r[0] & 0xffn;
  check('guard(PoolType=4): jbe НЕ взят (eax=0xFFFFFFF6)', guard(4) === 1n, 'al=0x' + guard(4).toString(16));
  check('guard(PoolType=14): jbe взят (eax=0)', guard(14) === 2n, 'al=0x' + guard(14).toString(16));
}

/* ====== 1e. Дальние переходы: RETF/RETFQ/IRETQ ============================== */
/* Баг (OVMF CpuDxe!SetCodeSelector): RETFQ (0xCB) исполнялся как обычный RET
   (один pop). Код push rcx(CS); lea rax,метка; push rax; retfq — после одного
   pop на стеке оставался селектор 0x38, и следующий ret прыгал на 0x38.
   Аналогично IRETQ обязан снимать 5 четверток (RIP,CS,RFLAGS,RSP,SS). */
say('== 1e. RETF/RETFQ/IRETQ (регрессия OVMF CpuDxe!SetCodeSelector) ==');
{
  const sp0 = BigInt(STACK + STACK_SZ - 0x100);
  const T1 = CODE + 0x80;
  let code = ba(movabs(RCX, 0x38),                                  // новый CS (аргумент)
                [0x48, 0x8d, 0x05, ...i32a(T1 - (CODE + 17))],      // lea rax,[rip->метка]
                [0x51, 0x50],                                       // push rcx (CS), push rax (RIP)
                [0xcb]);                                            // retfq: pop RIP, pop CS
  code = ba(code, new Array(T1 - CODE - code.length).fill(0x90), [0xb0, 0x01]);
  let t = exec(code);
  check('RETFQ: метка достигнута, стек сбалансирован (2 pop)',
        (t.cpu.r[0] & 0xffn) === 1n && t.cpu.r[4] === sp0,
        'al=0x' + (t.cpu.r[0] & 0xffn).toString(16) + ' rsp=' + hx(t.cpu.r[4]) + ' want ' + hx(sp0));

  const T2 = CODE + 0x80;
  let c2 = ba(movabs(RCX, 0x38), [0x51],                            // push CS (кладётся первым)
              movabs(RAX, T2), [0x50],                              // push RIP (верх стека)
              [0xca, 0x10, 0x00]);                                  // retf imm16: RIP,CS,RSP+=0x10
  c2 = ba(c2, new Array(T2 - CODE - c2.length).fill(0x90), [0xb0, 0x01]);
  t = exec(c2);
  check('RETF imm16: RIP/CS попнуты, RSP+=imm', (t.cpu.r[0] & 0xffn) === 1n && t.cpu.r[4] === sp0 + 0x10n,
        'al=0x' + (t.cpu.r[0] & 0xffn).toString(16) + ' rsp=' + hx(t.cpu.r[4]) + ' want ' + hx(sp0 + 0x10n));

  const T3 = CODE + 0x80;
  let c3 = ba(movabs(RSI, 0x18), [0x56],                            // push SS
              movabs(RDI, 0x5555000), [0x57],                       // push RSP
              movabs(RAX, 0x240), [0x50],                           // push RFLAGS (IF|ZF)
              movabs(RCX, 0x38), [0x51],                            // push CS
              movabs(RDX, T3), [0x52],                              // push RIP
              [0x48, 0xcf]);                                        // iretq
  c3 = ba(c3, new Array(T3 - CODE - c3.length).fill(0x90), [0xb0, 0x01], [0xf4]);
  t = exec(c3, { noHlt: true });
  // SDM: IRETQ грузит RIP/CS/RFLAGS/RSP/SS; итоговый RSP == сохранённому (не +8).
  // Проверяем al==1 (приземление в T3), т.к. HLT инкрементирует rip до остановки.
  check('IRETQ: кадр 5 четверток (RIP/RSP/IF/ZF восстановлены)',
        t.res.reason === 'hlt' && (t.cpu.r[0] & 0xffn) === 1n &&
        t.cpu.r[4] === 0x5555000n && t.cpu.flags.zf === 1 && t.cpu.flags.if === 1,
        'al=0x' + (t.cpu.r[0] & 0xffn).toString(16) + ' rsp=' + hx(t.cpu.r[4]) +
        ' zf=' + t.cpu.flags.zf + ' if=' + t.cpu.flags.if);
}

/* ====== 4. Строковые операции: rep movs/stos/lods, repe/repne cmps/scas ====== */
say('== 4. Строковые операции (rep movs/stos/cmps/scas/lods) ==');
{
  const pat = (n, f) => Array.from({ length: n }, (_, k) => f(k));

  /* rep movsb — блочный путь (несовпадающие области) */
  const p4000 = pat(4000, (k) => (k * 7 + 3) & 0xff);
  let t = exec(ba(movabs(RSI, DATA + 0x1000), movabs(RDI, DATA + 0x5000), movabs(RCX, 4000),
                  [0xf3, 0xa4]),
               { data: ba(new Array(0x1000).fill(0), p4000) });
  let ok = true;
  { const b = t.mem.readBytes(DATA + 0x5000, 4000);
    for (let k = 0; k < 4000; k++) if (b[k] !== p4000[k]) { ok = false; break; } }
  check('rep movsb 4000: данные совпали', ok);
  check('rep movsb 4000: rsi/rdi += 4000, rcx=0',
        t.cpu.r[6] === BigInt(DATA + 0x1000 + 4000) && t.cpu.r[7] === BigInt(DATA + 0x5000 + 4000) &&
        t.cpu.r[1] === 0n, 'rsi=' + hx(t.cpu.r[6]) + ' rcx=' + hx(t.cpu.r[1]));

  /* rep movsd (F3 A5): поблочно, ширина 4 */
  t = exec(ba(movabs(RSI, DATA + 0x1000), movabs(RDI, DATA + 0x4000), movabs(RCX, 100),
              [0xf3, 0xa5]),
           { data: ba(new Array(0x1000).fill(0), pat(400, (k) => k + 1)) });
  ok = true;
  { const b = t.mem.readBytes(DATA + 0x4000, 400);
    for (let k = 0; k < 400; k++) if (b[k] !== ((k + 1) & 0xff)) { ok = false; break; } }
  check('rep movsd 100: данные совпали, rdi += 400', ok && t.cpu.r[7] === BigInt(DATA + 0x4000 + 400),
        'rdi=' + hx(t.cpu.r[7]));

  /* rep movsb с перекрытием dst=src+1 -> ПОПОБУЛЕВО (не поблочный сдвиг) */
  t = exec(ba(movabs(RSI, DATA + 0x1000), movabs(RDI, DATA + 0x1001), movabs(RCX, 300),
              [0xf3, 0xa4]),
           { data: ba(new Array(0x1000).fill(0), pat(300, (k) => (k + 1) & 0xff)) });
  ok = true;
  { const b = t.mem.readBytes(DATA + 0x1001, 300);
    for (let k = 0; k < 300; k++) if (b[k] !== 1) { ok = false; break; } }   // все = исходный src[0]
  check('rep movsb overlap dst=src+1: посимвольная семантика', ok,
        'b0=' + t.mem.readU8(DATA + 0x1001) + ' b5=' + t.mem.readU8(DATA + 0x1006));

  /* backward rep movsb (std) — общий цикл */
  t = exec(ba([0xfd], movabs(RSI, DATA + 0x1007), movabs(RDI, DATA + 0x2007), movabs(RCX, 8),
              [0xf3, 0xa4]),
           { data: ba(new Array(0x1000).fill(0), pat(8, (k) => 0xa0 + k)) });
  ok = true;
  { const b = t.mem.readBytes(DATA + 0x2000, 8);
    for (let k = 0; k < 8; k++) if (b[k] !== 0xa0 + k) { ok = false; break; } }
  check('std + rep movsb: копия назад, rsi/rdi уменьшены',
        ok && t.cpu.r[6] === BigInt(DATA + 0x1000 - 1) && t.cpu.r[7] === BigInt(DATA + 0x2000 - 1),
        'rsi=' + hx(t.cpu.r[6]));

  /* rep stosb — fillMem, в т.ч. крупный блок */
  t = exec(ba(movabs(RAX, 0x5a), movabs(RDI, DATA + 0x100), movabs(RCX, 60000), [0xf3, 0xaa]));
  ok = true;
  { const b = t.mem.readBytes(DATA + 0x100, 60000);
    for (let k = 0; k < 60000; k++) if (b[k] !== 0x5a) { ok = false; break; } }
  check('rep stosb 60000: заполнено, rdi += 60000, rcx=0',
        ok && t.cpu.r[7] === BigInt(DATA + 0x100 + 60000) && t.cpu.r[1] === 0n,
        'rdi=' + hx(t.cpu.r[7]));

  /* rep stosq — общий цикл (ширина 8) */
  t = exec(ba(movabs(RAX, 0x1122334455667788n), movabs(RDI, DATA + 0x100), movabs(RCX, 4),
              [0x48, 0xf3, 0xab]));
  ok = t.mem.readU64(DATA + 0x100) === 0x1122334455667788n &&
       t.mem.readU64(DATA + 0x118) === 0x1122334455667788n &&
       t.cpu.r[7] === BigInt(DATA + 0x100 + 32);
  check('rep stosq 4: паттерн qword, rdi += 32', ok, 'rdi=' + hx(t.cpu.r[7]));

  /* одиночные stosb/lodsb/movsb без rep: rcx не меняется */
  t = exec(ba(movabs(RAX, 0x77), movabs(RDI, DATA), movabs(RCX, 9), [0xaa],
              movabs(RSI, DATA), [0xac], [0xa4]),
           { regs: { rdi: DATA } });
  check('одиночные stosb/lodsb/movsb: rcx не тронут, адреса сдвинуты',
        t.mem.readU8(DATA) === 0x77 && (t.cpu.r[0] & 0xffn) === 0x77n &&
        t.cpu.r[1] === 9n && t.cpu.r[7] === BigInt(DATA + 2) && t.cpu.r[6] === BigInt(DATA + 2),
        'rcx=' + hx(t.cpu.r[1]) + ' rdi=' + hx(t.cpu.r[7]));

  /* repne scasb: стоп на первом совпадении (ZF=1) */
  const hello = [...Buffer.from('HELLO\0HELLO\0', 'latin1')];
  t = exec(ba(movabs(RAX, 0x4c), movabs(RDI, DATA + 0x100), movabs(RCX, 10), [0xf2, 0xae]),
           { data: ba(new Array(0x100).fill(0), hello) });
  check('repne scasb: стоп на L (idx2): rdi=+3, rcx=7, ZF=1',
        t.cpu.r[7] === BigInt(DATA + 0x103) && t.cpu.r[1] === 7n && t.cpu.flags.zf === 1,
        'rdi=' + hx(t.cpu.r[7]) + ' rcx=' + hx(t.cpu.r[1]) + ' zf=' + t.cpu.flags.zf);

  /* repe scasb: стоп на первом несовпадении (ZF=0) */
  t = exec(ba(movabs(RAX, 0x4c), movabs(RDI, DATA + 0x100), movabs(RCX, 10), [0xf3, 0xae]),
           { data: ba(new Array(0x100).fill(0), [...Buffer.from('LLLX', 'latin1')]) });
  check('repe scasb: стоп на X (idx3): rdi=+4, rcx=6, ZF=0',
        t.cpu.r[7] === BigInt(DATA + 0x104) && t.cpu.r[1] === 6n && t.cpu.flags.zf === 0,
        'rdi=' + hx(t.cpu.r[7]) + ' zf=' + t.cpu.flags.zf);

  /* repne scasb без совпадения: rcx=0, флаги от последнего CMP */
  t = exec(ba(movabs(RAX, 0x5a), movabs(RDI, DATA + 0x100), movabs(RCX, 8), [0xf2, 0xae]),
           { data: ba(new Array(0x100).fill(0), [...Buffer.from('ABCDEFGH', 'latin1')]) });
  check('repne scasb без совпадения: rcx=0, rdi=+8, ZF=0 (H vs Z)',
        t.cpu.r[1] === 0n && t.cpu.r[7] === BigInt(DATA + 0x108) && t.cpu.flags.zf === 0 &&
        t.cpu.flags.cf === 0,   // 0x5a - 0x48: CF=0
        'rcx=' + hx(t.cpu.r[1]) + ' cf=' + t.cpu.flags.cf);

  /* граница порога fast-пути: cnt=7 (общий цикл) и cnt=8 (скан) — одинаково */
  const seedsame = ba(new Array(0x100).fill(0), [...Buffer.from('ZZZZZZQ', 'latin1')]);
  const t7 = exec(ba(movabs(RAX, 0x51), movabs(RDI, DATA + 0x100), movabs(RCX, 7), [0xf2, 0xae]),
                  { data: seedsame });
  const t8 = exec(ba(movabs(RAX, 0x51), movabs(RDI, DATA + 0x100), movabs(RCX, 8), [0xf2, 0xae]),
                  { data: seedsame });
  check('scasb cnt=7 (общий) == cnt=8 (скан): позиция Q (idx6)',
        t7.cpu.r[1] === 0n && t8.cpu.r[1] === 1n &&
        t7.cpu.r[7] === BigInt(DATA + 0x107) && t8.cpu.r[7] === BigInt(DATA + 0x107) &&
        t7.cpu.flags.zf === 1 && t8.cpu.flags.zf === 1,
        't7=' + hx(t7.cpu.r[7]) + '/' + hx(t7.cpu.r[1]) + ' t8=' + hx(t8.cpu.r[7]) + '/' + hx(t8.cpu.r[1]));

  /* repe cmpsb: стоп на различии; repne cmpsb: стоп на равенстве */
  t = exec(ba(movabs(RSI, DATA + 0x100), movabs(RDI, DATA + 0x200), movabs(RCX, 10), [0xf3, 0xa6]),
           { data: ba(new Array(0x100).fill(0), [...Buffer.from('ABCDEF', 'latin1'), 0x11],
                      new Array(0xF9).fill(0), [...Buffer.from('ABCDEF', 'latin1'), 0x22],
                      new Array(0x10000 - 0x207).fill(0)) });
  check('repe cmpsb: стоп на различии idx6: rsi/rdi=+7, rcx=3, ZF=0',
        t.cpu.r[6] === BigInt(DATA + 0x107) && t.cpu.r[7] === BigInt(DATA + 0x207) &&
        t.cpu.r[1] === 3n && t.cpu.flags.zf === 0,
        'rcx=' + hx(t.cpu.r[1]) + ' zf=' + t.cpu.flags.zf);
  t = exec(ba(movabs(RSI, DATA + 0x100), movabs(RDI, DATA + 0x200), movabs(RCX, 6), [0xf2, 0xa6]),
           { data: ba(new Array(0x100).fill(0), [...Buffer.from('ABCDEF', 'latin1')],
                      new Array(0xFA).fill(0), [0x10, 0x20, 0x30, 0x44, 0x50, 0x60]) });
  check('repne cmpsb: стоп на равенстве idx3 (D): rsi/rdi=+4, rcx=2, ZF=1',
        t.cpu.r[6] === BigInt(DATA + 0x104) && t.cpu.r[7] === BigInt(DATA + 0x204) &&
        t.cpu.r[1] === 2n && t.cpu.flags.zf === 1,
        'rcx=' + hx(t.cpu.r[1]) + ' zf=' + t.cpu.flags.zf);

  /* предохранитель: гигантский RCX -> CpuHalt, без зависания */
  t = exec(ba(movabs(RDI, DATA), movabs(RAX, 0), movabs(RCX, 0x10000000), [0xf3, 0xaa]),
           { max: 100 });
  check('rep stosb rcx=2^28: останов по MAX_REP (throw)',
        t.res.reason && String(t.res.reason).includes('rep:'), 'reason=' + t.res.reason);
}

/*__NEXT__*/

/* =================== 8. Прогон реального PeiCore (инфо) ================== */
say('== 8. Реальный код: PeiCore из FV_RECOVERY.fd ==');
function deepFind(nodes, pred, acc = []) {
  for (const n of nodes || []) {
    if (pred(n)) acc.push(n);
    if (n.children) acc.push(...deepFind(n.children, pred, acc));
    if (n.files) acc.push(...deepFind(n.files, pred));
    if (n.sections) acc.push(...deepFind(n.sections, pred));
  }
  return acc;
}
if (fdPath && fs.existsSync(fdPath)) {
  try {
    const fd = fs.readFileSync(fdPath);
    const res = Fv.parseFd(fd);
    const peiCore = deepFind(res.volumes, (x) => x.typeName === 'PEI_CORE')[0];
    const pe32 = peiCore && (Fv.findSection(peiCore.sections, 0x10) || Fv.findSection(peiCore.sections, 0x12));
    if (!pe32) {
      say('  [SKIP] PE32 секция PeiCore не найдена');
    } else {
      const info = Pe.parseAny(Fv.sectionBytes(pe32));
      const mem = new Memory();
      const IMG = 0x10000000, IMG_SZ = 0x80000;
      // Как в WinHost: временное ОЗУ, нижняя половина — стек SEC/PEI
      const TRAM = 0x40000000, TRAM_SZ = 0x20000, STK_SZ = TRAM_SZ >> 1;
      mem.addRegion(IMG, IMG_SZ, 'PeiCore');
      mem.addRegion(TRAM, TRAM_SZ, 'temp-ram');
      mem.ensure(TRAM, TRAM_SZ);
      const li = Pe.loadToMemory(mem, info, Fv.sectionBytes(pe32), 0, IMG);
      // EFI_SEC_PEI_HAND_OFF на стеке (раскладка PiPeiCis.h, размер 0x38)
      const SEC_DATA = TRAM + STK_SZ - 0x200;
      mem.writeU16(SEC_DATA, 0x38);
      mem.writeU64(SEC_DATA + 0x08, BigInt(TRAM));            // TemporaryRamBase
      mem.writeU64(SEC_DATA + 0x10, BigInt(TRAM_SZ));         // TemporaryRamSize
      mem.writeU64(SEC_DATA + 0x18, BigInt(TRAM));            // StackBase
      mem.writeU64(SEC_DATA + 0x20, BigInt(STK_SZ));          // StackSize
      mem.writeU64(SEC_DATA + 0x28, BigInt(TRAM + STK_SZ));   // PeiTemporaryRamBase
      mem.writeU64(SEC_DATA + 0x30, BigInt(TRAM_SZ - STK_SZ));// PeiTemporaryRamSize
      const stops = [];
      const cpu = new X86.Cpu(mem, {
        hooks: {
          io: (port, size, v, w) => (w ? undefined : 0n),
          unsupported: (c, e) => {
            stops.push('UNSUP ' + e.detail.op + ' @0x' + BigInt(e.detail.rip).toString(16) +
              ' [' + e.detail.bytes.map((x) => x.toString(16).padStart(2, '0')).join(' ') + ']');
            return false;
          },
        },
      });
      cpu.r[4] = BigInt(TRAM + STK_SZ - 0x100);               // вершина стека
      cpu.setG(0, BigInt(SEC_DATA));                          // rcx = SecCoreData
      cpu.setG(1, 0n);                                        // rdx = PpiList = NULL
      cpu.rip = BigInt(li.entry);
      let res2;
      try { res2 = cpu.run(300000); }
      catch (e) { res2 = { count: e.instrCount || 0, rip: e.instrRip, reason: 'throw:' + e.message, error: e }; }
      say('  образ: entry=0x' + li.entry.toString(16) + ' sizeOfImage=0x' + info.sizeOfImage.toString(16));
      say('  выполнено инструкций: ' + res2.count + ', остановка: ' + res2.reason);
      for (const s of stops.slice(0, 6)) say('    ' + s);
      if (res2.error) say('    ошибка: ' + res2.error.message);
      check('PeiCore: > 500 инструкций реального x64-кода', res2.count > 500,
            res2.count + ' инстр., ' + res2.reason);
    }
  } catch (e) {
    say('  [SKIP] ' + e.message);
  }
} else {
  say('  [SKIP] образ прошивки не передан');
}


/* ================================ Итог ================================== */
say('');
say(`Итого: ${passes} OK, ${fails} FAIL`);
const text = out.join('\r\n') + '\n';
fs.writeFileSync(reportPath, text, 'utf8');
console.log('report -> ' + reportPath + '  OK=' + passes + '  FAIL=' + fails);
if (fails) {
  for (const line of out) if (line.includes('[FAIL]') || line.includes('UNSUP')) console.log(line.trim());
}
process.exit(fails ? 1 : 0);
