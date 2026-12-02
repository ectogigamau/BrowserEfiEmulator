/* pei.js вЂ” Р·Р°РїСѓСЃРє РќРђРЎРўРћРЇР©Р•Р“Рћ РєРѕРґР° PEI-С„Р°Р·С‹ (SEC + PEI_CORE + PEIM) РёР· FV_RECOVERY.fd
 *
 * Воспроизводит поведение EmulatorPkg/Win/Host (WinHost.c) в браузере/Node:
 *   1. выделяет память (2 x 64 МБ), temp RAM, magic page;
 *   2. отображает FV поверх RAM на 0x102000000 (FixUp по образцу WinFdAddress);
 *   3. СЃС‚СЂРѕРёС‚ magic page EMU_MAGIC_PAGE_LAYOUT Рё EMU_THUNK_PPI (СЃ "РІСЃС‚СЂРѕРµРЅРЅС‹Рј"
 *      EMU_THUNK_PROTOCOL: malloc/valloc/free/WriteStdErr/...), PPI-СЃРїРёСЃРєРё;
 *   4. РіСЂСѓР·РёС‚ SEC Рё PEI_CORE (PE32+ -> РїР°РјСЏС‚СЊ, СЂРµР»РѕРєР°С†РёРё, TE вЂ” РїРѕ РѕР±СЂР°Р·С†Сѓ
 *      ImageLoader.c / PeiEmuPeCoffExtraActionLib.c);
 *   5. вызывает реальный SEC(SecCoreData, PpiList), который сам находит и
 *      РІС‹Р·С‹РІР°РµС‚ СЂРµР°Р»СЊРЅС‹Р№ PEI_CORE; РІСЃРµ СЃРµСЂРІРёСЃС‹ EFI_PEI_SERVICES РїРµСЂРµС…РІР°С‚С‹РІР°СЋС‚СЃСЏ
 *      С‡РµСЂРµР· host-call-С‚Р°Р±Р»РёС†Сѓ CPU Рё РёСЃРїРѕР»РЅСЏСЋС‚СЃСЏ РЅР° JavaScript (thunk).
 *
 * Р’СЃРµ СЃС‚СЂСѓРєС‚СѓСЂС‹ РґР°РЅРЅС‹С… (EFI_PEI_SERVICES, PPI-РґРµСЃРєСЂРёРїС‚РѕСЂС‹, hand-off, ...)
 * СЃС‚СЂРѕСЏС‚СЃСЏ РІ РїР°РјСЏС‚Рё РіРѕСЃС‚СЏ РІ С‚РѕС‡РЅРѕСЃС‚Рё РїРѕ Р·Р°РіРѕР»РѕРІРєР°Рј EDK2.
 */
(function (global) {
  'use strict';

  const EERR = (n) => 0x8000000000000000n | BigInt(n);
  const EFI = {
    SUCCESS: 0n,
    LOAD_ERROR: EERR(1),
    INVALID_PARAMETER: EERR(2),
    UNSUPPORTED: EERR(3),
    BAD_BUFFER_SIZE: EERR(4),
    BUFFER_TOO_SMALL: EERR(5),
    NOT_READY: EERR(6),
    DEVICE_ERROR: EERR(7),
    WRITE_PROTECTED: EERR(8),
    OUT_OF_RESOURCES: EERR(9),
    VOLUME_CORRUPTED: EERR(11),
    VOLUME_FULL: EERR(19),
    NO_MEDIA: EERR(12),
    MEDIA_CHANGED: EERR(13),
    NOT_FOUND: EERR(14),
    ACCESS_DENIED: EERR(15),
    ABORTED: EERR(21),
    SECURITY_VIOLATION: EERR(26),
    EFI_ERROR: (s) => (BigInt(s) & 0x8000000000000000n) === 0x8000000000000000n
  };
  const ST = {
    0x0n: 'SUCCESS', 0x8000000000000001n: 'LOAD_ERROR', 0x8000000000000002n: 'INVALID_PARAMETER',
    0x8000000000000003n: 'UNSUPPORTED', 0x8000000000000005n: 'BUFFER_TOO_SMALL',
    0x8000000000000006n: 'NOT_READY', 0x8000000000000007n: 'DEVICE_ERROR',
    0x8000000000000008n: 'WRITE_PROTECTED', 0x8000000000000009n: 'OUT_OF_RESOURCES',
    0x800000000000000en: 'NOT_FOUND', 0x8000000000000015n: 'ABORTED',
    0x800000000000001an: 'SECURITY_VIOLATION'
  };

  /* ---------------------------- адреса/размеры ----------------------------
   * РђРґСЂРµСЃР° РіРѕСЃС‚СЏ вЂ” РѕР±С‹С‡РЅС‹Рµ Number (memory.js СЂР°Р±РѕС‚Р°РµС‚ СЃ Number-Р°РґСЂРµСЃР°РјРё). */
  const P = {
    MAGIC_PAGE: 0x1013000000,      // PcdPeiServicesTablePage (EMU_MAGIC_PAGE)
    MAGIC_SIZE: 0x200000,          // 2 МБ
    FD_BASE: 0x102000000,          // PcdEmuFdBaseAddress
    FD_SIZE: 0x00CA0000,
    FV_RECOVERY_SIZE: 0x00C80000,
    TEMP_RAM: 0x104000000,         // PcdTemporaryRamBase
    TEMP_RAM_SIZE: 0x20000,        // PcdTemporaryRamSize
    RAM_SIZE: 0x4000000,           // 64 МБ на регион ("64!64")
    RAM0_BASE: 0x0,
    RAM1_BASE: 0x110000000,
    PERSIST_SIZE: 0x4000000,       // PcdPersistentMemorySize = 64 МБ
    STACK_ALIGN: 16
  };

  /* EFI_SEC_PEI_HAND_OFF: смещения полей (x64) */
  const HANDOFF = {
    DataSize: 0x00, BootFirmwareVolumeBase: 0x08, BootFirmwareVolumeSize: 0x10,
    TemporaryRamBase: 0x18, TemporaryRamSize: 0x20, PeiTemporaryRamBase: 0x28,
    PeiTemporaryRamSize: 0x30, StackBase: 0x38, StackSize: 0x40
  };
  const SEC_HANDOFF_SIZE = 0x48;

  /* EFI_PEI_PPI_DESCRIPTOR: { UINT64 Flags; EFI_GUID *Guid; VOID *Ppi; } */
  const PPI_DESC_SIZE = 0x18;
  const PPI_FLAGS_PPI = 0x00000010;
  const PPI_FLAGS_PRIVATE = 0x00020000;
  const PPI_FLAGS_TERMINATE = 0x80000000;

  /* PPI GUID'ы (из MdePkg/EmulatorPkg) */
  const G = {
    // gEmuThunkPpiGuid из EmulatorPkg.dec:34-42 (old EMU_THUNK_PPI_GUID macro
    // B958B78C-... в Include/Ppi/EmuThunk.h не используется кодом PEI/SEC)
    EmuThunkPpi: 'E113F896-75CF-F640-817F-C85A79E8AE67',
    TemporaryRamSupport: '278c97e1-36a9-474a-b3c7-bd9ba7f967af',
    Reset2: '6cc45765-cce4-42fd-bc56-011aaac6c9a8',
    FirmwareVolumeInfo: '2fb7794-98e9-104c-b4fe-c31f9818d4bc',
    FirmwareVolumeInfo2: 'ce346b66-653f-4648-a80d-70ff81f12e78',
    EmuThunkProto: '5CF32E0B-8EDF-2E44-9CDA-93205E99EC1C'
  };

  function stName(s) {
    const b = BigInt(s) & 0xffffffffffffffffn;
    return ST[b] || ('0x' + b.toString(16));
  }
  function hx(n) {
    const b = typeof n === 'bigint' ? n : BigInt(n >>> 0);
    return '0x' + (b & 0xffffffffffffffffn).toString(16).toUpperCase();
  }
  /* ================================ движок ================================ */
  class PeiEngine {
    /* opts: { fvImage: Uint8Array (РІРµСЃСЊ FD), log(fn), serial(fn), trace } */
    constructor(opts = {}) {
      this.opts = opts || {};
      this.log = opts.log || (() => {});
      this.serial = opts.serial || ((s) => process.stdout.write(s));
      this.fvImage = opts.fvImage;             // РІРµСЃСЊ FV_RECOVERY.fd (FD)
      this.ppiLog = !!opts.ppiLog;
      // Decompression accelerator (Tiano/LZMA) inside DxeCore: guest modules
      // still execute purely from FD; only the decoder is host-side (armDxeDecompAccel).
      this.fastDecompress = opts.fastDecompress !== false;
      this.dxeAccelDone = false;
      this.mem = new global.Memory();
      this.traps = [];                          // {kind, detail}
      this.done = null;                         // причина завершения
      this.instrTotal = 0;
      this.svcCalls = {};
      this.ppiDb = [];                          // [{guid, attrAddr, attr, instanceAddr}]
      this.notifyDb = [];                       // [{guid, notifyType, callback, descrAddr}]
      this.hobs = [];                           // дамп HOB'ов
      this.bootMode = 0;                        // BOOT_FULL_CONFIGURATION
      this.reset = null;                        // {type, cause}
      this.modulesRun = [];
      // Host -> guest callbacks (WinHost: timer thread WinThunk.c + WinGopInput key events)
      this.timerCb = 0;                         // guest fn addr from Thunk.SetTimer
      this.timerPeriodMs = 0;
      this.lastTickMs = 0;
      this.interruptsEnabled = true;            // analog of WinThunk mInterruptEnabled
      this.guestCbBusy = false;                 // re-entrancy guard for callGuestFn
      this.keyScratch = 0;                      // guest buffer with EFI_KEY_DATA for MakeCallback
    }

    log_(msg) { this.log(msg); }

    /* ------------------------- размещение памяти ------------------------- */
    setupMemory() {
      const mem = this.mem;
      // регионы RAM (в WinHost — два VirtualAlloc по 64 МБ; у нас — ленивые страницы)
      this.ram = [
        { base: P.RAM0_BASE, size: P.RAM_SIZE },
        { base: P.RAM1_BASE, size: P.RAM_SIZE }
      ];
      this.magicAddr = P.MAGIC_PAGE;
      this.temp = { base: P.TEMP_RAM, size: P.TEMP_RAM_SIZE };
      this.fdBase = P.FD_BASE;

      mem.addRegion(P.RAM0_BASE, P.RAM_SIZE, 'RAM0', 'ram');
      mem.addRegion(P.RAM1_BASE, P.RAM_SIZE, 'RAM1', 'ram');
      mem.addRegion(P.MAGIC_PAGE, P.MAGIC_SIZE, 'MagicPage', 'reserved');
      mem.addRegion(P.TEMP_RAM, P.TEMP_RAM_SIZE, 'TemporaryRam', 'ram');

      // FV: РѕС‚РѕР±СЂР°Р¶Р°РµРј FD РІ РїР°РјСЏС‚СЊ РіРѕСЃС‚СЏ (РІ WinHost СЌС‚Рѕ CopyMem РІ FdBase)
      mem.addRegion(P.FD_BASE, P.FD_SIZE, 'Fd(FV_RECOVERY)', 'rom');
      mem.writeBytes(P.FD_BASE, this.fvImage);

      // FixUpFirmwareVolume: если FvLength в заголовке некорректен — починить
      // EFI_FIRMWARE_VOLUME_HEADER: ZeroVector[16] @0, FileSystemGuid[16] @0x10,
      // FvLength u64 @0x20, Signature '_FVH' u32 @0x28
      const FVH_SIG = 0x4856465f; // '_FVH'
      const sig = mem.readU32(P.FD_BASE + 0x28);
      if (sig !== FVH_SIG) throw new Error('FD: bad FV signature @0: 0x' + sig.toString(16));
      let fvLen = Number(mem.readU64(P.FD_BASE + 0x20));
      if (fvLen === 0 || fvLen > P.FD_SIZE) {
        fvLen = P.FV_RECOVERY_SIZE;
        mem.writeU64(P.FD_BASE + 0x20, BigInt(fvLen));
        this.log_('FixUp: FvLength restored = 0x' + fvLen.toString(16));
      }
      this.fvRecoverySize = fvLen;

      // Р°СЂРµРЅС‹ (СЌРјСѓР»СЏС†РёСЏ host malloc/valloc вЂ” РІРЅРµ РѕС‚С‡РёС‚С‹РІР°РµРјРѕР№ guest RAM,
      // РєР°Рє РІ WinHost: С…РѕСЃС‚-РїР°РјСЏС‚СЊ РЅРµ РІС…РѕРґРёС‚ РІ gSystemMemory[])
      mem.addArena(0x20000000, 0x4000000, 'arena-malloc');
      mem.addArena(0x24000000, 0x8000000, 'arena-alloc');
      this.fdSize = P.FD_SIZE;
      mem.ensure(P.MAGIC_PAGE, P.MAGIC_SIZE);
      mem.ensure(P.TEMP_RAM, P.TEMP_RAM_SIZE);
    }

    /* хост-аллокаторы: как WinMalloc/WinValloc — выделяем из гостевой памяти */
    hostMalloc(size) { try { return this.mem.alloc(size, 16, ''); } catch (e) { return 0; } }
    hostFree(addr) { /* bump-аллокатор: не освобождаем (как в WinHost free не нужен) */ }

    /* --------------------------- Р·Р°РїРёСЃРё СЃС‚СЂСѓРєС‚СѓСЂ -------------------------- */
    writeGuid(addr, guidStr) {
      const h = String(guidStr).replace(/[{}\-\s]/g, '');
      if (h.length !== 32) throw new Error('writeGuid: bad GUID: ' + guidStr);
      const b = new Uint8Array(16);
      for (let i = 0; i < 16; i++) b[i] = parseInt(h.substring(i * 2, i * 2 + 2), 16);
      // EFI_GUID в памяти: Data1/Data2/Data3 little-endian, Data4 как есть
      let t;
      t = b[0]; b[0] = b[3]; b[3] = t; t = b[1]; b[1] = b[2]; b[2] = t;
      t = b[4]; b[4] = b[5]; b[5] = t; t = b[6]; b[6] = b[7]; b[7] = t;
      this.mem.writeBytes(addr, b);
    }
    readGuid(addr) {
      const b = this.mem.readBytes(addr, 16);
      const u32 = (o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
      const u16 = (o) => b[o] | (b[o + 1] << 8);
      const hex = (n, w) => n.toString(16).padStart(w, '0').toUpperCase();
      return `${hex(u32(0), 8)}-${hex(u16(4), 4)}-${hex(u16(6), 4)}-` +
        `${hex(b[8], 2)}${hex(b[9], 2)}-${Array.from(b.slice(10, 16)).map((x) => hex(x, 2)).join('')}`;
    }
    /* ============================ CPU + thunk-РёРЅС„СЂР°СЃС‚СЂСѓРєС‚СѓСЂР° ============================ */
    initCpu() {
      const mem = this.mem;
      const cpu = this.cpu = new global.X86.Cpu(mem);
      this.tsc = 0n;
      this.postCode = 0;
      cpu.hooks.io = (port, size, value, isWrite) => {
        if (isWrite) {
          const v = Number(value & (size === 1 ? 0xFFn : size === 2 ? 0xFFFFn : 0xFFFFFFFFn));
          if (port === 0x3F8) this.onSerialChar(v);       // 16550 THR
          else if (port === 0x80) this.postCode = v;      // POST-код
        } else {
          if (port === 0x3FD) return 0x60n;               // LSR: THR empty + data ready=0
          return 0xFFn;
        }
        return undefined;
      };
      cpu.hooks.cpuid = (cpu) => {
        const set = (a, b, c, d) => {
          cpu.rax = BigInt(a >>> 0); cpu.rbx = BigInt(b >>> 0);
          cpu.rcx = BigInt(c >>> 0); cpu.rdx = BigInt(d >>> 0);
        };
        const leaf = Number(cpu.rax & 0xffffffffn);
        if (leaf === 0) return set(0x16, 0x756e6547, 0x6c65746e, 0x49656e69);
        if (leaf === 1) return set(0x000506e0, 0x00100800, 0x1ffaffff, 0x1f8bfbff);
        if (leaf === 4 || leaf === 0xb || leaf === 0x1f) return set(0, 0, 0, 0); // cache/topo: РїСѓСЃС‚Рѕ
        if (leaf === 0x80000000) return set(0x80000008, 0, 0, 0);
        if (leaf === 0x80000001) return set(0, 0, 0, 0x28100000);
        if (leaf === 0x80000008) return set(0x06300630, 0, 0, 0);
        return set(0, 0, 0, 0);
      };
      cpu.hooks.rdtsc = () => (this.tsc += 1000n);
      cpu.hooks.hlt = () => false;                        // hlt -> остановка (останов PEI)
      cpu.hooks.int = (cpu, n) => {
        this.traps.push({ kind: 'int', rip: hx(cpu.instrStart), text: 'INT ' + n });
        return false;                                     // Р±СЂРѕСЃРёС‚ CpuHalt
      };
      cpu.hooks.unsupported = (cpu, err) => {
        const d = err.detail || {};
        const bytes = (d.bytes || []).map((b) => b.toString(16).padStart(2, '0')).join(' ');
        this.traps.push({ kind: 'unsup', rip: hx(d.rip !== undefined ? d.rip : cpu.instrStart), text: `${err.message} (${bytes})` });
        this.log_(`UNSUP ${err.message} @${hx(d.rip)} (${bytes})`);
        return false;                                     // РЅРµ РїСЂРѕСЃРєР°РєРёРІР°РµРј: РѕСЃС‚Р°РЅРѕРІРёС‚СЊ Рё С‡РёРЅРёС‚СЊ РёРЅС‚РµСЂРїСЂРµС‚Р°С‚РѕСЂ
      };
      return cpu;
    }

    onSerialChar(v) {
      const ch = String.fromCharCode(v);
      this.serialBuf = (this.serialBuf || '') + ch;
      if (ch === '\n' || (this.serialBuf && this.serialBuf.length > 200)) {
        this.onSerialLine(this.serialBuf);
        this.serialBuf = '';
      }
    }
    onSerialLine(s) {
      s = s.replace(/[\r\n]+$/, '');
      if (s) { this.serialLines = this.serialLines || []; this.serialLines.push(s); }
      this.serial(s);
    }

    /* СЂРµРіРёСЃС‚СЂР°С†РёСЏ host-С„СѓРЅРєС†РёРё РїРѕ РіРѕСЃС‚РµРІРѕРјСѓ Р°РґСЂРµСЃСѓ (РїРµСЂРµС…РІР°С‚ CALL/JMP) */
    host(addr, name, fn) {
      this.hostNames = this.hostNames || {};
      this.hostNames[addr] = name;
      this.cpu.hostCall(addr, fn, name);
      return addr;
    }
    /* выделение пула в гостевой памяти (bump) */
    pool(size, align = 16) { return this.mem.alloc(size, align, 'pei-pool'); }
    /* выделение "host malloc" — из arena (аналог WinMalloc/WinValloc) */
    memAlloc(size, align = 16) {
      try { return this.mem.alloc(size, align, 'host-malloc'); } catch (e) { return 0; }
    }

    /* Таблица функций в памяти гостя: каждый слот содержит САМ на себя указатель,
     * а вызов по этому адресу перехватывается hostCall-таблицей CPU.
     * Так гость корректно читает [Table+off] (не NULL) и делает call reg. */
    buildFnTable(names) {
      const base = this.pool(names.length * 8);
      names.forEach((n, i) => {
        const slot = base + i * 8;
        this.mem.writePtr(slot, slot);
        this.host(slot, n, (cpu, hc) => this.thunkProtoFn(n, cpu));
      });
      return base;
    }

    // ============================================================
    // EMU_THUNK_PROTOCOL (гостевая таблица; методы исполняет JS)
    // Порядок полей — EmulatorPkg/Include/Protocol/EmuThunk.h
    // ============================================================
    buildThunkProtocol() {
      const mem = this.mem;
      // Порядок строго по struct _EMU_THUNK_PROTOCOL (EmulatorPkg/Include/Protocol/EmuThunk.h:201-242)
      const names = [
        'Thunk.WriteStdErr', 'Thunk.ConfigStdIn', 'Thunk.WriteStdOut', 'Thunk.ReadStdIn', 'Thunk.PollStdIn',
        'Thunk.Malloc', 'Thunk.Valloc', 'Thunk.Free',
        'Thunk.PeCoffGetEntryPoint', 'Thunk.RelocateExtra', 'Thunk.UnloadExtra',
        'Thunk.EnableInterrupts', 'Thunk.DisableInterrupts',
        'Thunk.QueryPerformanceFrequency', 'Thunk.QueryPerformanceCounter',
        'Thunk.Sleep', 'Thunk.CpuSleep', 'Thunk.Exit',
        'Thunk.GetTime', 'Thunk.SetTime', 'Thunk.SetTimer',
        'Thunk.GetNextProtocol'
      ];
      const proto = this.thunkProto = this.buildFnTable(names);

      const readWcs = (addr, chars) => {
        const b = mem.readBytes(addr, chars * 2);
        let s = '';
        for (let i = 0; i + 1 < b.length; i += 2) {
          const c = b[i] | (b[i + 1] << 8);
          if (c === 0) break;
          s += String.fromCharCode(c);
        }
        return s;
      };
      this.thunkHandlers = {
        'Thunk.WriteStdErr': (cpu) => {
          const b = mem.readBytes(Number(cpu.rcx), Number(cpu.rdx));
          let s = '';
          for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
          this.onSerialLine(s);
          return EFI.SUCCESS;
        },
        'Thunk.WriteStdOut': (cpu) => {
          const b = mem.readBytes(Number(cpu.rcx), Number(cpu.rdx));
          let s = '';
          for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
          this.onSerialLine(s);
          return EFI.SUCCESS;
        },
        'Thunk.ConfigStdIn': () => EFI.SUCCESS,
        'Thunk.ReadStdIn': (cpu) => { mem.writeU8(Number(cpu.rcx), 0); return EFI.SUCCESS; },
        'Thunk.PollStdIn': (cpu) => { mem.writeU8(Number(cpu.rcx), 0); return EFI.SUCCESS; },
        'Thunk.Malloc': (cpu) => {
          const p = this.memAlloc(Number(cpu.rcx));
          if (!p) return EFI.OUT_OF_RESOURCES;
          mem.writePtr(Number(cpu.rdx), p);
          return EFI.SUCCESS;
        },
        'Thunk.Valloc': (cpu) => {
          const p = this.memAlloc(Number(cpu.rcx), 0x1000);
          if (!p) return EFI.OUT_OF_RESOURCES;
          mem.writePtr(Number(cpu.rdx), p);
          return EFI.SUCCESS;
        },
        'Thunk.Free': () => EFI.SUCCESS,
        'Thunk.PeCoffGetEntryPoint': (cpu) => {
          // (Pe32Data, *EntryPoint) — Pe32Data = адрес PE заголовка в памяти гостя
          const pe32 = Number(cpu.rcx);
          let hdr = pe32;
          try {
            if (mem.readU16(pe32) === 0x5a4d /* MZ */) hdr = pe32 + (mem.readU32(pe32 + 0x3c) & 0xffff);
            if (mem.readU32(hdr) !== 0x00004550 /* PE */) throw new Error('bad PE sig');
            const epRva = mem.readU32(hdr + 24 + 0x10); // OptionalHeader.AddressOfEntryPoint (PE32/PE32+ общий сдвиг)
            mem.writePtr(Number(cpu.rdx), pe32 + epRva);
            return EFI.SUCCESS;
          } catch (e) { return EFI.LOAD_ERROR; }
        },
        'Thunk.RelocateExtra': () => EFI.SUCCESS,
        'Thunk.UnloadExtra': () => EFI.SUCCESS,
        // WinThunk.c mInterruptEnabled: timer thread calls the callback only when enabled
        'Thunk.EnableInterrupts': () => { this.interruptsEnabled = true; return undefined; },
        'Thunk.DisableInterrupts': () => { this.interruptsEnabled = false; return undefined; },
        // UINT64 EFIAPI QueryPerformanceFrequency (VOID) — значение прямо в RAX
        'Thunk.QueryPerformanceFrequency': () => 10000000n, // 10 МГц, как QueryPerformanceFrequency на Windows
        // UINT64 EFIAPI QueryPerformanceCounter (VOID) — значение прямо в RAX
        'Thunk.QueryPerformanceCounter': () => (this.tsc += 1000n),
        'Thunk.Sleep': (cpu) => { this.tsc += BigInt(Number(cpu.rcx)) / 100n; return undefined; }, // VOID Sleep(Nanoseconds)
        'Thunk.CpuSleep': () => { this.tsc += 1000n; return undefined; },                          // VOID
        'Thunk.Exit': (cpu) => { this.exitRequested = true; return undefined; },                   // VOID Exit(Status)
        // VOID GetTime(EFI_TIME *Time, EFI_TIME_CAPABILITIES *Cap OPTIONAL)
        // EFI_TIME (16 байт): u16 Year@0, u8 Month@2, u8 Day@3, u8 Hour@4,
        // u8 Minute@5, u8 Second@6, pad@7, u32 Nanosecond@8, s16 TimeZone@12,
        // u8 Daylight@14, pad@15. День обязан быть >= 1, иначе FatIsValidTime
        // отклоняет время и SetInfo(FILE_INFO) на создании файла падает.
        'Thunk.GetTime': (cpu) => {
          const t = Number(cpu.rcx);
          const d = new Date();
          mem.writeU16(t + 0, d.getFullYear());
          mem.writeU8(t + 2, d.getMonth() + 1); mem.writeU8(t + 3, d.getDate());
          mem.writeU8(t + 4, d.getHours()); mem.writeU8(t + 5, d.getMinutes());
          mem.writeU8(t + 6, d.getSeconds()); mem.writeU8(t + 7, 0);
          mem.writeU32(t + 8, 0);
          mem.writeU16(t + 12, 0x7FF);         // TimeZone: EFI_UNSPECIFIED_TIMEZONE
          mem.writeU8(t + 14, 0); mem.writeU8(t + 15, 0);
          const c = Number(cpu.rdx);
          if (c && c < 0x8000000000000000) { mem.writeU32(c, 1); mem.writeU32(c + 4, 1); mem.writeU8(c + 8, 0); }
          return undefined;
        },
        'Thunk.SetTime': () => EFI.SUCCESS,   // EFI_STATUS
        // VOID SetTimer(PeriodMs, CallBack) — WinThunk.c WinNtSetTimer:
        // Period==0 or CallBack==NULL stops the timer thread.
        'Thunk.SetTimer': (cpu) => {
          const period = Number(cpu.rcx) >>> 0;
          const cb = Number(cpu.rdx);
          this.timerPeriodMs = period;
          this.timerCb = (period !== 0 && cb !== 0 && Number.isFinite(cb)) ? cb : 0;
          this.lastTickMs = Date.now();
          return undefined;
        },
        'Thunk.GetNextProtocol': () => EFI.NOT_FOUND
      };
      return proto;
    }
    thunkProtoFn(name, cpu) {
      const fn = this.thunkHandlers[name];
      if (!fn) { this.log_('thunk: no handler for ' + name); return EFI_UNSUPPORTED; }
      return fn(cpu) ?? EFI.SUCCESS;
    }

    // ============================================================
    // Host -> guest callback. WinHost calls guest pointers (timer thread,
    // WinGopInput key events) with the main thread suspended; here we run
    // the callback between chunks and fully restore CPU state, so the
    // interrupted guest code notices nothing.
    // ============================================================
    callGuestFn(fnAddr, a1, a2, maxInstr = 20000000) {
      const cpu = this.cpu;
      if (this.guestCbBusy || !fnAddr) return null;
      this.guestCbBusy = true;
      const SENT = 0x1000000000;                 // unmapped; RET pops it -> hooks.exec stops (число, rip — number)
      const saveR = cpu.r.slice(0), saveRip = cpu.rip;
      const saveF = Object.assign({}, cpu.flags);
      const saveXmm = cpu.xmm.map((r) => r.u8.slice());
      const saveMxcsr = cpu.mxcsr, saveCr8 = cpu.cr8;
      const prevHook = cpu.hooks.exec;
      cpu.hooks.exec = (rip, c) => {
        if (rip === SENT) return 'cb-return';
        return prevHook ? prevHook(rip, c) : null;
      };
      // MS x64: entry rsp ≡ 8 (mod 16); 32-byte shadow space above the
      // return address — align, save 40 bytes (sentinel slot + shadow), call.
      const base = cpu.rsp & ~15n;
      const saveStk = this.mem.readBytes(Number(base - 8n), 40);
      let res = null;
      try {
        cpu.rsp = base;
        cpu.push(SENT);
        cpu.rcx = a1 === undefined ? 0 : a1;
        cpu.rdx = a2 === undefined ? 0 : a2;
        cpu.rip = Number(fnAddr);
        res = cpu.run(maxInstr);
        if (res.reason === 'count') {
          this.log_('callGuestFn(0x' + (fnAddr >>> 0).toString(16) + '): instruction cap ' + maxInstr + ' exceeded');
          res.reason = 'cb-overrun';
        }
      } finally {
        cpu.hooks.exec = prevHook;
        for (let i = 0; i < 16; i++) cpu.r[i] = saveR[i];
        cpu.rip = saveRip;
        /* Восстанавливаем флаги НА том же объекте: JIT-блоки кэшируют ссылку
           cpu.flags в прологе, поэтому подменять сам объект нельзя. */
        Object.assign(cpu.flags, saveF);
        for (let i = 0; i < 16; i++) cpu.xmm[i].u8.set(saveXmm[i]);
        cpu.mxcsr = saveMxcsr; cpu.cr8 = saveCr8;
        this.mem.writeBytes(Number(base - 8n), saveStk);
        this.guestCbBusy = false;
      }
      return res;
    }

    /* Run from the execution loop between chunks: analog of the WinHost
     * timer thread (WinThunk.c:300-345) and key notify (WinGopInput.c:281-284:
     * AddQ happened in pushKey, now MakeCallback). */
    pumpCallbacks() {
      if (this.guestCbBusy) return;
      if (this.timerCb && this.interruptsEnabled) {
        const now = Date.now();
        const delta = now - this.lastTickMs;
        if (delta >= 1000) this.lastTickMs = now;      // "debugger case" skip (WinThunk.c:333)
        else if (delta > 0) { this.lastTickMs = now; this.callGuestFn(this.timerCb, delta, 0); }
      }
      const gop = this.gop;
      if (gop && gop.makeCb && gop.notifyQ && gop.notifyQ.length) {
        const k = gop.notifyQ.shift();
        if (!this.keyScratch) this.keyScratch = this.pool(16);
        const o = this.keyScratch;                     // EFI_KEY_DATA (12 bytes) for the callback
        this.mem.writeU16(o + 0, k.scan);
        this.mem.writeU16(o + 2, k.unicode);
        this.mem.writeU32(o + 4, k.shift);
        this.mem.writeU32(o + 8, k.toggle);
        this.callGuestFn(gop.makeCb, gop.cbCtx, o);
      }
    }
    // ============================================================
    // EMU_THUNK_PPI + начальный PPI-список + magic page
    // ============================================================
    buildThunkPpi() {
      const mem = this.mem;
      // struct EMU_THUNK_PPI { fn*3; INTN Argc; CHAR8 **Argv; CHAR8 **Envp; UINTN PersistentMemorySize; UINT8 PersistentMemory[0]; }
      // PersistentMemory вЂ” inline РјР°СЃСЃРёРІ РІ РєРѕРЅС†Рµ СЃС‚СЂСѓРєС‚СѓСЂС‹ (ThunkPpi->PersistentMemory),
      // значит 64 МБ должны лежать ровно по thunkPpi+0x38 — берём фиксированный адрес.
      const persBase = 0x30000000;
      const ppi = persBase;
      mem.ensure(ppi, 0x40 + P.PERSIST_SIZE);
      mem.addRegion(ppi, 0x40 + P.PERSIST_SIZE, 'ThunkPpi+PersistentMemory', 'reserved');
      const pers = ppi + 0x38;
      // первые 3 поля — указатели на функции: self-pointer + перехват вызова
      mem.writePtr(ppi + 0x00, ppi + 0x00);
      mem.writePtr(ppi + 0x08, ppi + 0x08);
      mem.writePtr(ppi + 0x10, ppi + 0x10);
      this.host(ppi + 0x00, 'ThunkPpi.MemoryAutoScan', (cpu) => {
        const idx = Number(cpu.rcx);
        if (idx >= this.ram.length) return EFI.UNSUPPORTED;
        mem.writePtr(Number(cpu.rdx), this.ram[idx].base);
        mem.writeU64(Number(cpu.r8), BigInt(this.ram[idx].size));
        return EFI.SUCCESS;
      });
      this.host(ppi + 0x08, 'ThunkPpi.FirmwareDevices', (cpu) => {
        const idx = Number(cpu.rcx);
        if (idx >= 1) return EFI.UNSUPPORTED; // РѕРґРёРЅ FD: FV_RECOVERY (+ С…РІРѕСЃС‚ NV)
        mem.writePtr(Number(cpu.rdx), P.FD_BASE);
        mem.writeU64(Number(cpu.r8), BigInt(this.fdSize));
        // FixUp = FdBase - PcdEmuFdBaseAddress(0x102000000, из FDF BaseAddress) = 0
        mem.writePtr(Number(cpu.r9), 0);
        return EFI.SUCCESS;
      });
      this.host(ppi + 0x10, 'ThunkPpi.Thunk', (cpu) => { cpu.rax = BigInt(this.thunkProto); });
      // Argc/Argv/Envp
      const argvStr = this.pool(8); mem.writeBytes(argvStr, [0x65, 0x6d, 0x75, 0]); // "emu"
      const argv = this.pool(16); mem.writePtr(argv, argvStr); mem.writePtr(argv + 8, 0);
      mem.writeU64(ppi + 0x18, 1n);            // Argc
      mem.writePtr(ppi + 0x20, argv);          // Argv
      mem.writePtr(ppi + 0x28, 0);             // Envp
      // PersistentMemory: 64 РњР‘ РіРѕСЃС‚РµРІРѕР№ РїР°РјСЏС‚Рё СЃСЂР°Р·Сѓ Р·Р° СЃС‚СЂСѓРєС‚СѓСЂРѕР№ (Р»РµРЅРёРІС‹Рµ СЃС‚СЂР°РЅРёС†С‹)
      mem.writeU64(ppi + 0x30, BigInt(P.PERSIST_SIZE));
      mem.ensure(ppi + 0x38, P.PERSIST_SIZE);
      this.persistentMemory = ppi + 0x38;
      this.thunkPpi = ppi;
      return ppi;
    }

    // ============================================================
    // Host device "Graphics Window" (GOP): EMU_IO_THUNK_PROTOCOL +
    // EMU_GRAPHICS_WINDOW_PROTOCOL. Semantics = WinHost.exe (Win/Host).
    // Pixels/keys/mouse live in this.gop (js/gop.js); the guest side is
    // EmuGopDxe from the FD (real code, no host DLLs).
    // ============================================================
    buildGopDevice() {
      const mem = this.mem;
      const gop = this.gop = new (global.EmuGopHost)({ log: (s) => this.log_(s) });

      /* EMU_GRAPHICS_WINDOW_PROTOCOL table - field order strictly per
       * EmulatorPkg/Include/Protocol/EmuGraphicsWindow.h:110-120 */
      const gwNames = ['Gop.Size', 'Gop.CheckKey', 'Gop.KeySetState', 'Gop.GetKey',
        'Gop.RegisterKeyNotify', 'Gop.Blt', 'Gop.IsKeyPressed', 'Gop.CheckPointer',
        'Gop.GetPointerState'];
      const gwTable = this.buildFnTable(gwNames);

      /* gEmuGraphicsWindowProtocolGuid {0x30FD316A,...} - EmuGopDxe binds the
       * IO thunk instance whose ->Protocol GUID matches this one */
      const guid = this.pool(16);
      this.writeGuid(guid, '30FD316A-6728-2E41-A690-0D1333D8CAC1');
      const cfg = this.pool(64);
      mem.writeWcsZ(cfg, 'Graphics Window');

      /* Open(This): set Interface = window function table (WinGraphicsWindowOpen) */
      const openFn = this.pool(8);
      mem.writePtr(openFn, openFn);
      this.host(openFn, 'IoThunk.Open', (cpu) => {
        mem.writePtr(Number(cpu.rcx) + 8, gwTable);   // This->Interface
        return EFI.SUCCESS;
      });
      const closeFn = this.pool(8);
      mem.writePtr(closeFn, closeFn);
      this.host(closeFn, 'IoThunk.Close', () => EFI.SUCCESS);

      /* struct _EMU_IO_THUNK_PROTOCOL (EmuIoThunk.h:29-37):
       * { Protocol*, Interface*, ConfigString*, UINT16 Instance, Open, Close, Private } */
      const io = this.gopIoThunk = this.pool(64);
      mem.writePtr(io + 0, guid);
      mem.writePtr(io + 8, 0);                        // Interface: NULL until Open()
      mem.writePtr(io + 16, cfg);
      mem.writeU16(io + 24, 0);                       // Instance
      mem.writePtr(io + 32, openFn);
      mem.writePtr(io + 40, closeFn);
      mem.writePtr(io + 48, io);                      // Private
      (this.ioThunks || (this.ioThunks = [])).push(io);   // порядок обхода EmuBusDriver

      Object.assign(this.thunkHandlers, {
        'Gop.Size': (cpu) => gop.setSize(Number(cpu.rdx), Number(cpu.r8)),
        'Gop.CheckKey': () => gop.checkKey(),
        'Gop.KeySetState': (cpu) => gop.keySetState(mem.readU8(Number(cpu.rdx))),
        'Gop.GetKey': (cpu) => {
          const k = gop.popKeyFiltered();
          if (!k) return EFI.NOT_READY;
          const o = Number(cpu.rdx);                  // EFI_KEY_DATA (12 bytes)
          mem.writeU16(o + 0, k.scan);                //   ScanCode
          mem.writeU16(o + 2, k.unicode);             //   UnicodeChar
          mem.writeU32(o + 4, k.shift);               //   KeyShiftState
          mem.writeU32(o + 8, k.toggle);              //   KeyToggleState
          return EFI.SUCCESS;
        },
        'Gop.RegisterKeyNotify': (cpu) =>
          gop.registerKeyNotify(Number(cpu.rdx), Number(cpu.r8), Number(cpu.r9)),
        'Gop.Blt': (cpu) => {
          const a = Number(cpu.r9);                   // EMU_GRAPHICS_WINDOWS__BLT_ARGS
          return gop.blt(mem, Number(cpu.rdx), Number(cpu.r8),
            mem.readPtr(a + 0), mem.readPtr(a + 8), mem.readPtr(a + 16), mem.readPtr(a + 24),
            mem.readPtr(a + 32), mem.readPtr(a + 40), mem.readPtr(a + 48));
        },
        'Gop.IsKeyPressed': () => 0,                  // BOOLEAN false (WinHost: field unused)
        'Gop.CheckPointer': () => gop.checkPointer(),
        'Gop.GetPointerState': (cpu) => {
          /* EFI_SIMPLE_POINTER_STATE (SimplePointer.h:23-46): INT32 X/Y/Z @0/4/8,
           * BOOLEAN Left @12, Right @13 (всего 16 байт, packing 4). */
          const s = gop.getPointerState();
          if (!s) return EFI.NOT_READY;
          const o = Number(cpu.rdx);
          mem.writeU32(o + 0, s.x >>> 0);
          mem.writeU32(o + 4, s.y >>> 0);
          mem.writeU32(o + 8, s.z >>> 0);
          mem.writeU8(o + 12, s.left ? 1 : 0);
          mem.writeU8(o + 13, s.right ? 1 : 0);
          return EFI.SUCCESS;
        },

        /* GetNextProtocol(BOOLEAN EmuBusDriver, EMU_IO_THUNK_PROTOCOL **Instance)
         * - walk like GetNextThunkProtocol (ThunkProtocolList.c:99):
         * *Instance==NULL -> first entry; cur==ours -> next; last -> NOT_FOUND.
         * Реестр ioThunks: GOP + host-файловая система (buildFileSystemDevice). */
        'Thunk.GetNextProtocol': (cpu) => {
          const isBus = Number(cpu.rcx) !== 0;
          const pp = Number(cpu.rdx);
          const list = this.ioThunks || [];
          if (!isBus || !pp || !list.length) return EFI.NOT_FOUND;
          const cur = Number(mem.readPtr(pp));
          if (cur === 0) { mem.writePtr(pp, list[0]); return EFI.SUCCESS; }
          const idx = list.indexOf(cur);
          if (idx < 0 || idx + 1 >= list.length) return EFI.NOT_FOUND;
          mem.writePtr(pp, list[idx + 1]);
          return EFI.SUCCESS;
        }
      });
      return gop;
    }

    /* ======================================================================
     * Host-файловая система через EMU_IO_THUNK_PROTOCOL — как WinHost
     * (EmulatorPkg/Win/Host/WinFileSystem.c): host сам реализует
     * EFI_SIMPLE_FILE_SYSTEM_PROTOCOL + EFI_FILE_PROTOCOL в памяти гостя,
     * никакого FAT/BlockIo гостю не нужно. Гость: EmuBusDriverDxe ->
     * EmuSimpleFileSystemDxe (Supported по gEfiSimpleFileSystemProtocolGuid,
     * Open -> Interface=наша таблица) -> стандартный EFI_SIMPLE_FILE_SYSTEM
     * на контроллере -> DiskIo-less fs0: в Shell.
     * Порядок методов EFI_FILE_PROTOCOL — MdePkg (Open@8 ... Flush@80,
     * OpenEx..FlushEx=NULL); семантика — по WinFileSystem.c: Read на каталоге
     * выдаёт по одному EFI_FILE_INFO, после последнего — SUCCESS/0 байт;
     * GetInfo при малом буфере — BUFFER_TOO_SMALL с размером; Delete ->
     * EFI_WARN_DELETE_FAILURE, если удалить нельзя (handle всё равно закрыт).
     * ====================================================================== */
    buildFileSystemDevice() {
      if (typeof global.HostFs !== 'function') { this.log_('HostFs not linked — file system skipped'); return; }
      const mem = this.mem;
      const fs = this.fs = new global.HostFs({});

      const guid = this.pool(16);
      this.writeGuid(guid, '964E5B22-6459-11D2-8E39-00A0C969723B');  // gEfiSimpleFileSystemProtocolGuid
      const cfg = this.pool(64);
      mem.writeWcsZ(cfg, 'EmuHtmlFs');

      // GUID строго по MdePkg/MdePkg.dec (l1: 09576E92-6D3F-11D2-8E39-...)
      const F_INFO   = '09576E92-6D3F-11D2-8E39-00A0C969723B';   // gEfiFileInfoGuid
      const FS_INFO  = '09576E93-6D3F-11D2-8E39-00A0C969723B';   // gEfiFileSystemInfoGuid
      const FS_LABEL = 'DB47D7D3-FE81-11D3-9A35-0090273FC14D';   // gEfiFileSystemVolumeLabelInfoIdGuid
      const FI_SZ = 80;    // SIZE_OF_EFI_FILE_INFO
      const FSI_SZ = 36;   // SIZE_OF_EFI_FILE_SYSTEM_INFO
      const WARN_DELETE_FAILURE = 2n;
      // MdePkg/Include/Protocol/SimpleFileSystem.h: READ=1, WRITE=2, CREATE=BIT63(!)
      const MODE_WRITE = 2n, MODE_CREATE = 0x8000000000000000n, ATTR_DIRECTORY = 0x10n;

      /* host-хэндлы: непрозрачный указатель в памяти гостя -> JS-объект
       * {node, dir, pos, rw, list, idx}. Гость его не разименовывает. */
      const handles = this.fsHandles = new Map();

      /* EFI_FILE_PROTOCOL-таблица хоста: Revision + 10 методов + 4 NULL */
      const fileTable = this.pool(128);
      mem.fillMem(fileTable, 0, 128);
      mem.writeU64(fileTable, 0x10000n);                    // EFI_FILE_PROTOCOL_REVISION
      const off = (m) => { const o = { Open: 8, Close: 16, Delete: 24, Read: 32, Write: 40,
        GetPosition: 48, SetPosition: 56, GetInfo: 64, SetInfo: 72, Flush: 80 }[m]; return fileTable + o; };
      ['Open', 'Close', 'Delete', 'Read', 'Write', 'GetPosition', 'SetPosition', 'GetInfo', 'SetInfo', 'Flush']
        .forEach((m) => mem.writePtr(off(m), off(m)));

      /* EFI_SIMPLE_FILE_SYSTEM_PROTOCOL: Revision + OpenVolume */
      const fsTable = this.pool(16);
      mem.writeU64(fsTable, 0x10000n);
      mem.writePtr(fsTable + 8, fsTable + 8);

      /* Хэндл = ПОЛНАЯ копия таблицы-структуры в памяти гостя (как в WinHost:
       * This->Interface = &Private->SimpleFileSystem, а не указатель-на-указатель:
       * гость зовёт This->Open = [This+8] напрямую из структуры. Слоты во всех
       * копиях одинаковые (адреса host-call), This в handler'е = адрес копии. */
      const newHandle = (h) => {
        const a = this.pool(128);
        mem.writeBytes(a, mem.readBytes(fileTable, 128));
        handles.set(a, h);
        return a;
      };
      const dirHandle = (node) => ({ node, dir: true, list: fs.sortedChildren(node), idx: 0, rw: true });
      // EFI_TIME (MdePkg/Include/Uefi/UefiBaseType.h:70): Year u16; Month/Day/Hour/Minute/Second/Pad1 u8;
      // Nanosecond u32; TimeZone s16; Daylight/Pad2 u8 — размер 16 байт
      const writeTime = (a, ms) => {
        const d = new Date(ms);
        mem.writeU16(a + 0, d.getFullYear());
        mem.writeU8(a + 2, d.getMonth() + 1); mem.writeU8(a + 3, d.getDate());
        mem.writeU8(a + 4, d.getHours()); mem.writeU8(a + 5, d.getMinutes()); mem.writeU8(a + 6, d.getSeconds());
        mem.writeU8(a + 7, 0); mem.writeU32(a + 8, 0);
        mem.writeU16(a + 12, 0x7FF);          // EFI_UNSPECIFIED_TIMEZONE
        mem.writeU8(a + 14, 0); mem.writeU8(a + 15, 0);
      };
      const writeInfo = (buf, res, nameOut, node) => {   // EFI_FILE_INFO (только после проверки размера)
        mem.fillMem(buf, 0, res);
        const sz = BigInt(node.dir ? 0 : node.len);
        mem.writeU64(buf + 0, BigInt(res)); mem.writeU64(buf + 8, sz); mem.writeU64(buf + 16, sz);
        writeTime(buf + 24, node.ctime); writeTime(buf + 40, node.atime); writeTime(buf + 56, node.mtime);
        mem.writeU64(buf + 72, BigInt(node.attrs));
        if (nameOut) mem.writeWcsZ(buf + FI_SZ, nameOut);
      };

      this.host(fsTable + 8, 'Fs.OpenVolume', (cpu) => {
        const pp = Number(cpu.rdx);
        if (!pp) return EFI.INVALID_PARAMETER;
        mem.writePtr(pp, newHandle(dirHandle(fs.root)));            // корень: перечисление уже активно
        return EFI.SUCCESS;
      });

      this.host(off('Open'), 'Fs.Open', (cpu) => {                  // (This, NewHandle, FileName, Mode, Attrs)
        const h = handles.get(Number(cpu.rcx));
        const pn = Number(cpu.rdx);
        if (!h || !pn) return EFI.INVALID_PARAMETER;
        const mode = cpu.r9;
        const attrs = mem.readU64(Number(cpu.rsp) + 0x28);          // arg5 (callHost положил ret-адрес)
        let name = (mem.readWcsZ(Number(cpu.r8)) || '').replace(/\//g, '\\');
        let node = h.dir ? h.node : h.node.parent;                  // база относительного пути
        if (name.startsWith('\\')) { node = fs.root; name = name.slice(1); }
        const parts = name.split('\\').filter((p) => p !== '' && p !== '.');
        for (let i = 0; i + 1 < parts.length; i++) {                // промежуточные компоненты
          if (parts[i] === '..') { if (node !== fs.root) node = node.parent; continue; }
          const c = fs.child(node, parts[i]);
          if (!c || !c.dir) return EFI.NOT_FOUND;
          node = c;
        }
        const last = parts.length ? parts[parts.length - 1] : null;
        const alloc = (nh) => { mem.writePtr(pn, newHandle(nh)); return EFI.SUCCESS; };
        if (last === null) return alloc(dirHandle(node));
        if (/[*?]/.test(last))                                      // wildcard -> handle-перечисление
          return alloc({ node, dir: true, list: fs.match(node, last), idx: 0, rw: true });
        if (last === '..') {                                        // WinHost: CreateFile("..") — на корне даёт корень
          if (node !== fs.root) node = node.parent;
          return alloc(dirHandle(node));
        }
        const c = fs.child(node, last);
        if (c) return c.dir ? alloc(dirHandle(c))
                            : alloc({ node: c, dir: false, pos: 0, rw: (mode & MODE_WRITE) !== 0n });
        if ((mode & MODE_CREATE) !== 0n) {
          if ((attrs & ATTR_DIRECTORY) !== 0n) {                    // CREATE+DIRECTORY -> mkdir
            const d = fs.mkdir(node, last);
            return d ? alloc(dirHandle(d)) : EFI.ACCESS_DENIED;
          }
          const f = fs.createFile(node, last);                      // OPEN_ALWAYS: без усечения
          return f ? alloc({ node: f, dir: false, pos: 0, rw: (mode & MODE_WRITE) !== 0n }) : EFI.ACCESS_DENIED;
        }
        return EFI.NOT_FOUND;
      });

      this.host(off('Close'), 'Fs.Close', (cpu) => {
        handles.delete(Number(cpu.rcx));
        return EFI.SUCCESS;
      });

      this.host(off('Delete'), 'Fs.Delete', (cpu) => {              // handle закрывается в любом случае
        const a = Number(cpu.rcx);
        const h = handles.get(a);
        if (!h) return EFI.INVALID_PARAMETER;
        handles.delete(a);
        const node = h.node;
        if (node === fs.root) return WARN_DELETE_FAILURE;
        if (node.dir) {
          if (node.children.size) return WARN_DELETE_FAILURE;       // RemoveDirectory: только пустой
        } else if (!h.rw || (node.attrs & 0x01)) {                  // read-only open/атрибут -> не удаляем
          return WARN_DELETE_FAILURE;
        }
        return fs.remove(node) ? EFI.SUCCESS : WARN_DELETE_FAILURE;
      });

      this.host(off('Read'), 'Fs.Read', (cpu) => {
        const h = handles.get(Number(cpu.rcx));
        const pbs = Number(cpu.rdx), buf = Number(cpu.r8);
        if (!h || !pbs) return EFI.INVALID_PARAMETER;
        const inSz = Number(mem.readU64(pbs));
        if (h.dir) {                                                // перечисление каталога
          if (h.idx >= h.list.length) { mem.writeU64(pbs, 0n); return EFI.SUCCESS; }
          const node = h.list[h.idx];
          const res = FI_SZ + (node.name.length + 1) * 2;
          if (inSz < res) { mem.writeU64(pbs, BigInt(res)); return EFI.BUFFER_TOO_SMALL; }
          writeInfo(buf, res, node.name, node);
          h.idx++;
          mem.writeU64(pbs, BigInt(res));
          return EFI.SUCCESS;
        }
        if (h.pos > h.node.len) { mem.writeU64(pbs, 0n); return EFI.DEVICE_ERROR; }
        if (h.pos === h.node.len) { mem.writeU64(pbs, 0n); return EFI.SUCCESS; }  // ровно EOF
        const n = Math.min(inSz, h.node.len - h.pos);
        if (n > 0 && buf) mem.writeBytes(buf, h.node.bytes.subarray(h.pos, h.pos + n));
        h.pos += n;
        h.node.atime = Date.now();
        mem.writeU64(pbs, BigInt(n));
        return EFI.SUCCESS;
      });

      this.host(off('Write'), 'Fs.Write', (cpu) => {
        const h = handles.get(Number(cpu.rcx));
        const pbs = Number(cpu.rdx), buf = Number(cpu.r8);
        if (!h || !pbs) return EFI.INVALID_PARAMETER;
        if (h.dir) return EFI.UNSUPPORTED;
        if (!h.rw) return EFI.ACCESS_DENIED;
        const inSz = Number(mem.readU64(pbs));
        if (inSz === 0) return EFI.SUCCESS;
        if (!buf || !fs.writeFile(h.node, h.pos, mem.readBytes(buf, inSz))) return EFI.VOLUME_FULL;
        h.pos += inSz;
        mem.writeU64(pbs, BigInt(inSz));
        return EFI.SUCCESS;
      });

      this.host(off('GetPosition'), 'Fs.GetPosition', (cpu) => {
        const h = handles.get(Number(cpu.rcx));
        if (!h) return EFI.INVALID_PARAMETER;
        if (h.dir) return EFI.UNSUPPORTED;
        mem.writeU64(Number(cpu.rdx), BigInt(h.pos));
        return EFI.SUCCESS;
      });

      this.host(off('SetPosition'), 'Fs.SetPosition', (cpu) => {
        const h = handles.get(Number(cpu.rcx));
        if (!h) return EFI.INVALID_PARAMETER;
        const pos = cpu.rdx;
        if (h.dir) {                                                // каталог: только сброс перечисления
          if (pos !== 0n) return EFI.UNSUPPORTED;
          h.list = fs.sortedChildren(h.node); h.idx = 0;
          return EFI.SUCCESS;
        }
        h.pos = pos === 0xFFFFFFFFFFFFFFFFn ? h.node.len : Number(pos);  // -1 -> конец файла
        return EFI.SUCCESS;
      });

      this.host(off('GetInfo'), 'Fs.GetInfo', (cpu) => {            // (This, Type, *BufferSize, Buffer)
        const h = handles.get(Number(cpu.rcx));
        const g = this.readGuid(Number(cpu.rdx));
        const pbs = Number(cpu.r8), buf = Number(cpu.r9);
        if (!h || !pbs) return EFI.INVALID_PARAMETER;
        const inSz = Number(mem.readU64(pbs));
        if (g === F_INFO) {
          const nameOut = h.node === fs.root ? '' : h.node.name;    // корень: имя пустое
          const res = FI_SZ + (nameOut.length + 1) * 2;
          if (inSz < res) { mem.writeU64(pbs, BigInt(res)); return EFI.BUFFER_TOO_SMALL; }
          writeInfo(buf, res, nameOut, h.node);
          mem.writeU64(pbs, BigInt(res));
          return EFI.SUCCESS;
        }
        if (g === FS_INFO) {
          const res = FSI_SZ + (fs.label.length + 1) * 2;
          if (inSz < res) { mem.writeU64(pbs, BigInt(res)); return EFI.BUFFER_TOO_SMALL; }
          mem.fillMem(buf, 0, res);
          mem.writeU64(buf + 0, BigInt(res));
          mem.writeU8(buf + 8, 0);                                  // ReadOnly = FALSE
          mem.writeU64(buf + 16, BigInt(fs.capacity));
          mem.writeU64(buf + 24, BigInt(Math.max(0, fs.capacity - fs.usedBytes())));
          mem.writeU32(buf + 32, 4096);                             // BlockSize
          mem.writeWcsZ(buf + FSI_SZ, fs.label);
          mem.writeU64(pbs, BigInt(res));
          return EFI.SUCCESS;
        }
        if (g === FS_LABEL) {
          const res = (fs.label.length + 1) * 2;
          if (inSz < res) { mem.writeU64(pbs, BigInt(res)); return EFI.BUFFER_TOO_SMALL; }
          mem.writeWcsZ(buf, fs.label);
          mem.writeU64(pbs, BigInt(res));
          return EFI.SUCCESS;
        }
        return EFI.UNSUPPORTED;
      });

      this.host(off('SetInfo'), 'Fs.SetInfo', (cpu) => {            // (This, Type, BufferSize, Buffer)
        const h = handles.get(Number(cpu.rcx));
        const g = this.readGuid(Number(cpu.rdx));
        const bsz = Number(cpu.r8), buf = Number(cpu.r9);
        if (!h || !buf) return EFI.INVALID_PARAMETER;
        if (g === FS_INFO) {
          const label = mem.readWcsZ(buf + FSI_SZ);
          if (bsz < FSI_SZ + (label.length + 1) * 2) return EFI.BAD_BUFFER_SIZE;
          fs.label = label || fs.label;
          return EFI.SUCCESS;
        }
        if (g === FS_LABEL) {
          fs.label = mem.readWcsZ(buf) || fs.label;
          return EFI.SUCCESS;
        }
        if (g === F_INFO) {                                         // атрибуты / размер / имя
          if (!h.dir && !h.rw) return EFI.ACCESS_DENIED;
          const node = h.node;
          node.attrs = (Number(mem.readU64(buf + 72)) & 0x37) | (node.dir ? 0x10 : 0);   // EFI_FILE_VALID_ATTR
          const newSize = Number(mem.readU64(buf + 8));
          if (!node.dir && newSize !== node.len) {
            if (newSize > fs.capacity) return EFI.VOLUME_FULL;
            fs.truncate(node, newSize);
          }
          const newName = mem.readWcsZ(buf + FI_SZ);
          if (newName && node !== fs.root && newName.toUpperCase() !== node.name.toUpperCase())
            if (!fs.rename(node, newName)) return EFI.ACCESS_DENIED;   // занято / некорректно
          return EFI.SUCCESS;
        }
        return EFI.UNSUPPORTED;
      });

      this.host(off('Flush'), 'Fs.Flush', (cpu) => {
        const h = handles.get(Number(cpu.rcx));
        if (!h) return EFI.INVALID_PARAMETER;
        if (h.dir) return EFI.SUCCESS;
        return h.rw ? EFI.SUCCESS : EFI.ACCESS_DENIED;              // как WinNtFileFlush
      });

      const openFn = this.pool(8);
      mem.writePtr(openFn, openFn);
      this.host(openFn, 'IoThunk.Fs.Open', (cpu) => {
        mem.writePtr(Number(cpu.rcx) + 8, fsTable);                 // This->Interface
        return EFI.SUCCESS;
      });
      const closeFn = this.pool(8);
      mem.writePtr(closeFn, closeFn);
      this.host(closeFn, 'IoThunk.Fs.Close', () => EFI.SUCCESS);

      const io = this.fsIoThunk = this.pool(64);
      mem.fillMem(io, 0, 64);
      mem.writePtr(io + 0, guid);
      mem.writePtr(io + 8, 0);                                      // Interface: NULL до Open()
      mem.writePtr(io + 16, cfg);
      mem.writeU16(io + 24, 1);                                     // Instance
      mem.writePtr(io + 32, openFn);
      mem.writePtr(io + 40, closeFn);
      mem.writePtr(io + 48, io);
      (this.ioThunks || (this.ioThunks = [])).push(io);
      this.fsTables = { fileTable, fsTable };   // адреса канонических слотов (проб/отладка)
      this.log_('Fs: host file system (no FAT), thunk=0x' + io.toString(16));
      return io;
    }

    /* ======================================================================
     * Виртуальный диск: EMU_BLOCK_IO_PROTOCOL thunk — как WinHost
     * (EmulatorPkg/Win/Host/WinBlockIo.c). Гостевой стек полностью из FD:
     * EmuBusDriverDxe -> EmuBlockIoDxe (Supported по gEmuBlockIoProtocolGuid,
     * Start -> Open() -> Interface = таблица {Reset, ReadBlocks, WriteBlocks,
     * Flush, CreateMapping}; CreateMapping заполняет EFI_BLOCK_IO_MEDIA
     * драйвера) -> EFI_BLOCK_IO/2 -> DiskIoDxe -> PartitionDxe -> FatPkg -> fs0:.
     * Носитель — «живой» Uint8Array из opts.getDisk() (worker-owned FatDisk);
     * записи гостя идут прямо в него, смена образа — по Reset прошивки.
     * ====================================================================== */
    buildBlockIoDevice() {
      if (typeof this.opts.getDisk !== 'function') { this.log_('BlockIo: no getDisk opt — disk skipped'); return null; }
      const mem = this.mem;
      const readOnly = !!this.opts.diskReadOnly;
      const img = () => { const b = this.opts.getDisk(); return (b && b.length) ? b : null; };

      const names = ['BlockIo.Reset', 'BlockIo.ReadBlocks', 'BlockIo.WriteBlocks',
        'BlockIo.Flush', 'BlockIo.CreateMapping'];
      const blkTable = this.buildFnTable(names);

      /* gEmuBlockIoProtocolGuid (EmulatorPkg/Include/Protocol/EmuBlockIo.h:18) */
      const guid = this.pool(16);
      this.writeGuid(guid, '6888A4AE-AFCE-E84B-9102-F7B9DAE6A030');
      const cfg = this.pool(64);
      mem.writeWcsZ(cfg, 'EmuHtmlDisk');

      const openFn = this.pool(8);
      mem.writePtr(openFn, openFn);
      this.host(openFn, 'IoThunk.Open', (cpu) => {
        mem.writePtr(Number(cpu.rcx) + 8, blkTable);   // This->Interface
        return EFI.SUCCESS;
      });
      const closeFn = this.pool(8);
      mem.writePtr(closeFn, closeFn);
      this.host(closeFn, 'IoThunk.Close', () => EFI.SUCCESS);

      /* struct _EMU_IO_THUNK_PROTOCOL (EmuIoThunk.h:29-37) */
      const io = this.blockIoThunk = this.pool(64);
      mem.fillMem(io, 0, 64);
      mem.writePtr(io + 0, guid);
      mem.writePtr(io + 8, 0);                         // Interface: NULL до Open()
      mem.writePtr(io + 16, cfg);
      mem.writeU16(io + 24, 2);                        // Instance (GOP=0, FS=1)
      mem.writePtr(io + 32, openFn);
      mem.writePtr(io + 40, closeFn);
      mem.writePtr(io + 48, io);
      (this.ioThunks || (this.ioThunks = [])).push(io);

      // EMU_BLOCK_READ/WRITE(This, MediaId, LBA, Token, BufferSize, Buffer) —
      // 6 аргументов: arg5/arg6 в стеке (callHost положил ret-адрес -> +0x28/+0x30)
      const BSIZE = 512;
      const req = (cpu) => ({
        lba: Number(cpu.r8),
        size: Number(mem.readU64(Number(cpu.rsp) + 0x28)),
        buf: Number(mem.readU64(Number(cpu.rsp) + 0x30)),
      });
      Object.assign(this.thunkHandlers, {
        'BlockIo.Reset': () => EFI.SUCCESS,
        'BlockIo.ReadBlocks': (cpu) => {
          const b = img(); if (!b) return EFI.NO_MEDIA;
          const r = req(cpu);
          if (!r.buf || r.size % BSIZE) return EFI.BAD_BUFFER_SIZE;
          if (r.size === 0) return EFI.SUCCESS;
          if (r.lba * BSIZE + r.size > b.length) return EFI.INVALID_PARAMETER;
          mem.writeBytes(r.buf, b, r.lba * BSIZE, r.size);
          return EFI.SUCCESS;
        },
        'BlockIo.WriteBlocks': (cpu) => {
          const b = img(); if (!b) return EFI.NO_MEDIA;
          if (readOnly) return EFI.WRITE_PROTECTED;
          const r = req(cpu);
          if (!r.buf || r.size % BSIZE) return EFI.BAD_BUFFER_SIZE;
          if (r.size === 0) return EFI.SUCCESS;
          if (r.lba * BSIZE + r.size > b.length) return EFI.INVALID_PARAMETER;
          mem.readInto(r.buf, r.size, b, r.lba * BSIZE);
          return EFI.SUCCESS;
        },
        'BlockIo.Flush': () => EFI.SUCCESS,
        // CreateMapping(This, EFI_BLOCK_IO_MEDIA *Media) — заполняем media драйвера
        // (EFI_BLOCK_IO_MEDIA, MdePkg/Include/Protocol/BlockIo.h:127-200, 48 байт)
        'BlockIo.CreateMapping': (cpu) => {
          const b = img(); if (!b) return EFI.NO_MEDIA;
          const m = Number(cpu.rdx); if (!m) return EFI.INVALID_PARAMETER;
          mem.fillMem(m, 0, 48);
          mem.writeU32(m + 0, 1);                      // MediaId
          mem.writeU8(m + 5, 1);                       // MediaPresent
          mem.writeU8(m + 7, readOnly ? 1 : 0);        // ReadOnly
          mem.writeU32(m + 12, BSIZE);                 // BlockSize
          mem.writeU32(m + 16, 1);                     // IoAlign
          mem.writeU64(m + 24, BigInt(Math.floor(b.length / BSIZE) - 1));  // LastBlock
          return EFI.SUCCESS;
        }
      });
      const b0 = img();
      this.log_('BlockIo: thunk=0x' + io.toString(16) + ' media=' + (b0 ? b0.length + ' B' : 'none') +
        (readOnly ? ' (ro)' : ''));
      return io;
    }

    /* EFI_PEI_PPI_DESCRIPTOR[]: EmuThunk, Reset2 (TERMINATE on the last one) - like WinHost.c:528-529 */
    buildSecPpiList() {
      const mem = this.mem;
      // 3-й дескриптор - "запасной" терминатор: Sec.c:89 делает
      // Ppi->Flags &= ~EFI_PEI_PPI_DESCRIPTOR_TERMINATE_LIST, где ~0x80000000u
      // как UINT64 равно 0x000000007FFFFFFF, т.е. первый терминатор уничтожается
      // целиком. Без второго SEC-ная PeiServicesLocatePpi (SecPeiServicesLib.c:108)
      // шла бы за конец списка. Sec.c копирует ровно Index=2 дескриптора, поэтому
      // запасной в объединённый список не попадает - как в настоящем WinHost.
      const list = this.pool(3 * PPI_DESC_SIZE);
      const gThunk = this.pool(16); this.writeGuid(gThunk, G.EmuThunkPpi);
      const gReset = this.pool(16); this.writeGuid(gReset, G.Reset2);
      // Reset2 PPI: { EMU_RESET2 Reset; } вЂ” self-pointer + РїРµСЂРµС…РІР°С‚
      const resetPpi = this.pool(8);
      mem.writePtr(resetPpi, resetPpi);
      this.host(resetPpi, 'Ppi.Reset2', (cpu) => {
        this.reset = { type: Number(cpu.rcx), cause: Number(cpu.rdx) };
        return 'reset2';
      });
      mem.writeU64(list + 0 * PPI_DESC_SIZE, BigInt(PPI_FLAGS_PPI));
      mem.writePtr(list + 0 * PPI_DESC_SIZE + 8, gThunk);
      mem.writePtr(list + 0 * PPI_DESC_SIZE + 0x10, this.thunkPpi);
      mem.writeU64(list + 1 * PPI_DESC_SIZE, BigInt((PPI_FLAGS_PPI | PPI_FLAGS_TERMINATE) >>> 0));
      mem.writePtr(list + 1 * PPI_DESC_SIZE + 8, gReset);
      mem.writePtr(list + 1 * PPI_DESC_SIZE + 0x10, resetPpi);
      mem.writeU64(list + 2 * PPI_DESC_SIZE, BigInt((PPI_FLAGS_PPI | PPI_FLAGS_TERMINATE) >>> 0));
      mem.writePtr(list + 2 * PPI_DESC_SIZE + 8, 0);
      mem.writePtr(list + 2 * PPI_DESC_SIZE + 0x10, 0);
      this.secPpiList = list;
      return list;
    }

    initMagicPage() {
      // EMU_MAGIC_PAGE_LAYOUT { PeiServicesTablePointer, PpiList, Thunk } вЂ” SEC/PeiCore РїРёС€СѓС‚ СЃР°РјРё
      this.mem.fillMem(P.MAGIC_PAGE, 0, 0x100);
    }

    /* EFI_SEC_PEI_HAND_OFF на вершине стека (WinHost.c:724-758) */
    buildHandoff() {
      const mem = this.mem;
      const secStackSize = P.TEMP_RAM_SIZE >> 1;
      let top = P.TEMP_RAM + secStackSize - SEC_HANDOFF_SIZE - P.STACK_ALIGN;
      top = top - (top % P.STACK_ALIGN); // арифметика: битовые операторы обрежут >2^31
      mem.writeU16(top + HANDOFF.DataSize, SEC_HANDOFF_SIZE);
      mem.writePtr(top + HANDOFF.BootFirmwareVolumeBase, P.FD_BASE);
      mem.writeU64(top + HANDOFF.BootFirmwareVolumeSize, BigInt(this.fvRecoverySize));
      mem.writePtr(top + HANDOFF.TemporaryRamBase, P.TEMP_RAM);
      mem.writeU64(top + HANDOFF.TemporaryRamSize, BigInt(P.TEMP_RAM_SIZE));
      mem.writePtr(top + HANDOFF.PeiTemporaryRamBase, P.TEMP_RAM + secStackSize);
      mem.writeU64(top + HANDOFF.PeiTemporaryRamSize, BigInt(P.TEMP_RAM_SIZE - secStackSize));
      mem.writePtr(top + HANDOFF.StackBase, P.TEMP_RAM);
      mem.writeU64(top + HANDOFF.StackSize, BigInt(secStackSize));
      this.handoff = top;
      this.secStackSize = secStackSize;
      return top;
    }

    // ============================================================
    // Старт: поиск SEC в BFV, загрузка XIP, вызов SEC(PeiCore)
    // ============================================================
    locateSec() {
      const Fv = global.Fv;
      const vol = Fv.parseVolume(this.fvImage, 0);
      const files = vol.files || [];
      // SECURITY_CORE = 0x03 (PiFirmwareFile.h)
      const sec = files.find((f) => f.type === 0x03) ||
                  files.find((f) => (f.name || '').match(/Sec/i));
      if (!sec) throw new Error('SEC (EFI_FV_FILETYPE_SECURITY_CORE) not found in BFV');
      const pe32 = Fv.findSection(sec.sections, 0x10 /* EFI_SECTION_PE32 */);
      if (!pe32) throw new Error('SEC PE32 section not found');
      if (pe32.buf !== this.fvImage) throw new Error('SEC PE32 is compressed — XIP impossible');
      // Р°Р±СЃРѕР»СЋСЋС‚РЅС‹Р№ Р°РґСЂРµСЃ PE32 РґР°РЅРЅС‹С… РІРЅСѓС‚СЂРё FD (XIP)
      const peAddr = P.FD_BASE + pe32.dataOff;
      const e_lfanew = this.mem.readU32(peAddr + 0x3c);
      const machine = this.mem.readU16(peAddr + e_lfanew + 4);
      const entryRva = this.mem.readU32(peAddr + e_lfanew + 24 + 0x10);
      const sizeOfImage = this.mem.readU32(peAddr + e_lfanew + 24 + 0x38);
      const imageBase = this.mem.readU64(peAddr + e_lfanew + 24 + 0x18);
      this.sec = {
        guid: sec.guid, name: sec.name, peAddr, entryRva, sizeOfImage, imageBase, machine,
        entry: peAddr + entryRva // XIP: Pe32Data == ImageBase (секции выровнены под 0x1000)
      };
      if (Number(imageBase) !== peAddr) {
        this.log_(`SEC: XIP ImageBase=${hx(imageBase)} != Pe32Data=${hx(peAddr)} (delta=${hx(BigInt(peAddr) - imageBase)})`);
      }
      return this.sec;
    }

    /* инициализация всего окружения (без запуска) */
    boot() {
      this.setupMemory();
      this.initCpu();
      this.buildThunkProtocol();
      this.buildGopDevice();
      this.buildFileSystemDevice();
      this.buildBlockIoDevice();
      this.buildThunkPpi();
      this.buildSecPpiList();
      this.initMagicPage();
      this.buildHandoff();
      this.locateSec();

      // СЌРјСѓР»СЏС†РёСЏ InternalSwitchStack (SwitchStack.nasm:43): lea rsp,[r9-0x20]; call
      // — входной RSP должен быть на 0x28 ниже handoff, чтобы спиллы
      // пролога SEC ([rsp+8],[rsp+0x10]) падали в shadow-зону, а не в EFI_SEC_PEI_HAND_OFF.
      const RET = 0x0f00; // РЅРµСЃСѓС‰РµСЃС‚РІСѓСЋС‰РёР№ Р°РґСЂРµСЃ СЃ hostCall-РѕСЃС‚Р°РЅРѕРІРєРѕР№
      this.host(RET, 'sec-return', () => 'sec-returned');
      const cpu = this.cpu;
      cpu.rip = Number(this.sec.entry);
      cpu.rcx = BigInt(this.handoff);    // SecCoreData
      cpu.rdx = BigInt(this.secPpiList); // PpiList
      cpu.rbp = 0n;
      cpu.flags.rf = 1;
      cpu.rsp = BigInt(this.handoff - 0x20);
      cpu.rsp -= 8n;                     // call РїСѓС€РёС‚ return-address
      this.mem.writePtr(Number(cpu.rsp), RET);
      this.log_(`SEC entry=${hx(this.sec.entry)} rsp=${hx(cpu.rsp)} handoff=${hx(this.handoff)} ppiList=${hx(this.secPpiList)}`);
      this.started = true;
      if (this.fastDecompress) this.armDxeDecompAccel();
      return this.sec;
    }

    /* ======================================================================
     * DXE-ускоритель распаковки (fastDecompress, по умолчанию включён).
     * Все модули по-прежнему исполняются ТОЛЬКО из FD: подменяются лишь два
     * «горячих» декодера внутри DxeCore — UefiTianoDecompress (секции
     * EFI_SECTION_COMPRESSION) и LzmaUefiDecompress (guided-секции LZMA) —
     * на host-реализации js/tiano.js и js/lzma.js (те же алгоритмы EDK2,
     * использованные для разбора FD). Если байты прологов не совпадают с
     * ожиданием — хук не ставится и распаковка идёт кодом гостя (честно).
     * RVA соответствуют сборке DxeCore из этого FD (temp/dxecore_efi_disasm.txt).
     * ====================================================================== */
    armDxeDecompAccel() {
      const DXE_BASE = 0x3ece000, DXE_SIZE = 0x4e000;   // base выделен DxeIpl детерминированно
      const self = this;
      const prev = this.cpu.hooks.exec;
      this.cpu.hooks.exec = (rip, c) => {
        if (!self.dxeAccelDone) {
          const a = Number(rip);
          if (a >= DXE_BASE + 0x1000 && a < DXE_BASE + DXE_SIZE) {
            self.installDxeDecompHooks();
            /* Акселератор живёт в hostCalls (срабатывает на call), глобальный
               поинструкционный хук больше не нужен — снимаем себя. */
            self.cpu.hooks.exec = prev;
          }
        }
        return prev ? prev(rip, c) : null;
      };
    }

    installDxeDecompHooks() {
      this.dxeAccelDone = true;
      const DXE_BASE = 0x3ece000;
      const mem = this.mem;
      const Tiano = global.Tiano, Lzma = global.Lzma;
      const EFI_INVALID = 0x8000000000000002n;
      this.accelHits = {};
      const targets = [
        // UefiTianoDecompress(Source, Destination, Scratch, Version)
        { rva: 0x30fd8, name: 'UefiTianoDecompress', pro: '44 89 4c 24 20 4c 89 44 24 18', fn: (cpu) => {
            const src = Number(cpu.rcx), dst = Number(cpu.rdx);
            const ver = Number(cpu.r9 & 0xffffffffn) || 1;
            const compSize = mem.readU32(src);
            const view = mem.readBytes(src, 8 + compSize);
            const out = Tiano.decompress(view, 0, view.length, ver);
            mem.writeBytes(dst, out);
            return 0;
          } },
        // LzmaUefiDecompress(Source, SourceSize, Destination, Scratch)
        { rva: 0x395a0, name: 'LzmaUefiDecompress', pro: '4c 89 4c 24 20 4c 89 44 24 18', fn: (cpu) => {
            const src = Number(cpu.rcx), size = Number(cpu.rdx), dst = Number(cpu.r8);
            const view = mem.readBytes(src, size);
            const out = Lzma.decompressGuided(view, 0, size);
            mem.writeBytes(dst, out);
            return 0;
          } }
      ];
      for (const t of targets) {
        const addr = DXE_BASE + t.rva;
        try {
          let ok = true;
          const want = t.pro.split(' ');
          for (let i = 0; i < want.length; i++)
            if (mem.readU8(addr + i) !== parseInt(want[i], 16)) { ok = false; break; }
          if (!ok) { this.log_(`ACCEL ${t.name}: prologue mismatch — staying on the guest decompressor`); continue; }
          this.host(addr, t.name + '#accel', (cpu) => {
            try {
              const r = t.fn(cpu);
              const hn = (this.accelHits[t.name] = (this.accelHits[t.name] || 0) + 1);
              if (hn <= 40) this.log_(`ACCEL hit ${t.name} #${hn}`);
              return r;
            }
            catch (e) { this.log_(`ACCEL ${t.name} EXC: ${e && e.message}`); return EFI_INVALID; }
          });
          this.log_(`ACCEL ${t.name} @${hx(addr)} (host decoder)`);
        } catch (e) {
          this.log_(`ACCEL ${t.name}: unavailable (${e && e.message})`);
        }
      }
    }

    /* выполнение; chunk — инструкции за раз; limit — всего */
    run(limit = 20000000, chunk = 500000) {
      const cpu = this.cpu;
      let total = 0;
      for (;;) {
        const r = cpu.run(Math.min(chunk, limit - total));
        total += r.count;
        this.instrTotal += r.count;
        if (r.reason === 'count') {
          if (total >= limit) { this.done = { reason: 'budget', rip: r.rip }; return { ...r, total }; }
          continue;
        }
        this.done = { reason: r.reason, rip: r.rip, error: r.error };
        if (r.reason !== 'sec-returned' && r.error) {
          this.log_(`STOP ${r.reason} @${hx(r.rip)}: ${r.error.message ? String(r.error.message).slice(0, 200) : ''}`);
        }
        return { ...r, total };
      }
    }
    // ============================================================
    // Дамп HOB-списка: сканируем RAM на EFI_HOB_HANDOFF_INFO_TABLE (type=1, ver=9)
    // ============================================================
    findHobList() {
      const mem = this.mem;
      const cands = [
        [P.RAM0_BASE + 0x1000, P.RAM0_BASE + P.RAM_SIZE],
        [P.RAM1_BASE, P.RAM1_BASE + P.RAM_SIZE],
        [P.TEMP_RAM, P.TEMP_RAM + P.TEMP_RAM_SIZE]
      ];
      for (const [lo, hi] of cands) {
        for (let a = lo; a + 0x38 <= hi; a += 8) {
          try {
            const len = mem.readU16(a);
            const type = mem.readU16(a + 2);
            if (type !== 1 || len < 0x38) continue;
            const version = mem.readU32(a + 4);
            if (version !== 9) continue;
            const memTop = mem.readU64(a + 0x10);
            const memBot = mem.readU64(a + 0x18);
            if (memBot > memTop || memTop > 0x100000000000n) continue;
            if (memBot < 0x1000n) continue;
            return a;
          } catch (e) { a += 0xff8; }
        }
      }
      return 0;
    }

    dumpHobs(limit = 200) {
      const mem = this.mem;
      const base = this.findHobList();
      if (!base) { this.hobs = []; return this.hobs; }
      const T = {
        1: 'HANDOFF', 2: 'MEMORY_ALLOCATION', 3: 'RESOURCE', 4: 'GUID_EXTENSION',
        5: 'FV', 6: 'CPU', 7: 'MEMORY_POOL', 9: 'FV2', 0x0b: 'UEFI_CAPSULE',
        0x0c: 'FV3', 0xfffe: 'UNUSED', 0xffff: 'END_OF_HOB_LIST'
      };
      const list = [];
      let a = base;
      for (let i = 0; i < limit; i++) {
        const len = mem.readU16(a);
        const type = mem.readU16(a + 2);
        if (len < 8 || a + len > base + 0x400000) break;
        const h = { addr: a, type, typeName: T[type] || ('0x' + type.toString(16)), length: len };
        if (type === 1) {
          h.bootMode = mem.readU32(a + 8);
          h.efiMemoryTop = mem.readU64(a + 0x10);
          h.efiMemoryBottom = mem.readU64(a + 0x18);
          h.freeTop = mem.readU64(a + 0x20);
          h.freeBottom = mem.readU64(a + 0x28);
          h.endOfHobList = mem.readU64(a + 0x30);
        } else if (type === 2) {
          h.guid = this.readGuid(a + 8);
          h.allocationStart = mem.readPtr(a + 0x18);
          h.allocationSize = mem.readU64(a + 0x20);
          h.memoryType = mem.readU32(a + 0x28);
        } else if (type === 3) {
          h.guid = this.readGuid(a + 8);
          h.resType = mem.readU32(a + 0x18);
          h.resAttributes = mem.readU32(a + 0x1c);
          h.physicalStart = mem.readU64(a + 0x20);
          h.resourceLength = mem.readU64(a + 0x28);
        } else if (type === 4) {
          h.guid = this.readGuid(a + 8);
          h.dataLen = len - 0x18;
        } else if (type === 5) {
          h.baseAddress = mem.readU64(a + 8);
          h.length = mem.readU64(a + 0x10);
        } else if (type === 6) {
          h.sizeOfMemory = mem.readU64(a + 8);
          h.pageSize = mem.readU16(a + 0x10) / 4096;
        }
        list.push(h);
        if (type === 0xffff) break;
        a += len;
      }
      this.hobs = list;
      return list;
    }

    /* СЃРІРѕРґРєР° СЃРѕСЃС‚РѕСЏРЅРёСЏ РїРѕСЃР»Рµ Р·Р°РїСѓСЃРєР° */
    status() {
      return {
        done: this.done,
        instrTotal: this.instrTotal,
        reset: this.reset,
        postCode: this.postCode,
        serialLines: (this.serialLines || []).length,
        traps: this.traps.slice(0, 10),
        hobCount: this.hobs.length,
        rip: this.cpu ? hx(this.cpu.rip) : undefined
      };
    }
  }

  const Api = { PeiEngine, P, HANDOFF, EFI, G, stName, hx, PPI_DESC_SIZE, SEC_HANDOFF_SIZE };
  global.Pei = Api;
  if (typeof module !== 'undefined' && module.exports) module.exports = Api;
})(typeof window !== 'undefined' ? window : globalThis);
