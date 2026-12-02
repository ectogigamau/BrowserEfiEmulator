/* pe.js — загрузчик PE32/PE32+ и TE образов (аналог BasePeCoffLib + ImageLoader.c).
 *
 * API:
 *   Pe.parseAny(b, off)          — автоопределение (MZ/PE или VZ/TE)
 *   Pe.parsePe(b, off)           — EFI_IMAGE_NT_HEADERS32/64
 *   Pe.parseTe(b, off)           — TE_IMAGE_HEADER ( stripped PE )
 *   Pe.relocateInMemory(mem, info, loadAddr, delta) — base relocs в памяти гостя
 *   Pe.loadToMemory(mem, info, raw, rawOff, loadAddr) — отобразить образ,
 *                                                        применить relocs; -> {entry, imageBase}
 *   Pe.rvaToRaw(info, rva)       — RVA -> смещение в файле/секции
 * info: { kind:'pe32'|'pe32+'|'te', machine, machineName, entryRva, imageBase,
 *         sizeOfImage, sizeOfHeaders, baseOfCode, subsystem, relocRva, relocSize,
 *         sections:[{name, rva, virtSize, rawOff, rawSize, chars, code, data}], te }
 * Все адреса — числа (JS number, точно до 2^53; образы EFI в ~4GB это покрывает).
 */
(function (global) {
  'use strict';

  /* ---------------------------- константы ---------------------------- */
  const MACHINES = { 0x8664: 'x64', 0x14c: 'IA32', 0xaa64: 'ARM64' };
  const SEC_CODE = 0x00000020, SEC_INIT = 0x00000040, SEC_UNINIT = 0x00000080,
        SEC_EXECUTE = 0x20000000, SEC_READ = 0x40000000, SEC_WRITE = 0x80000000;
  const REL = {
    ABSOLUTE: 0, HIGH: 1, LOW: 2, HIGH_LOW: 3,
    DIR64: 10, HIGH_ADJ: 5 /*IA64, не поддерживаем*/
  };
  const SUBSYSTEM_NAMES = { 0: 'UNKNOWN', 1: 'NATIVE', 2: 'WINDOWS_GUI', 3: 'WINDOWS_CUI',
    10: 'EFI_APPLICATION', 11: 'EFI_BOOT_SERVICE_DRIVER', 12: 'EFI_RUNTIME_DRIVER',
    13: 'EFI_ROM', 14: 'EFI_BOOT_APPLICATION' };

  function PeError(msg) { const e = new Error(msg); e.name = 'PeError'; return e; }

  /* ---------------------------- утилиты ------------------------------ */
  const u8 = (b, o) => b[o];
  const u16 = (b, o) => b[o] | (b[o + 1] << 8);
  const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) + (b[o + 3] * 0x1000000));
  function u64(b, o) {
    const lo = u32(b, o) >>> 0, hi = u32(b, o + 4) >>> 0;
    return hi * 0x100000000 + lo;
  }
  function secName(b, o) {
    let s = '';
    for (let i = 0; i < 8 && b[o + i] !== 0; i++) s += String.fromCharCode(b[o + i]);
    return s;
  }
  const alignUp = (v, a) => (a ? (v + a - 1) & ~(a - 1) : v);

  /* Разбор описателя секций (40 байт) — общий для PE и TE. */
  function parseSections(b, off, count) {
    const secs = [];
    for (let i = 0; i < count; i++) {
      const o = off + i * 40;
      const chars = u32(b, o + 36) >>> 0;
      secs.push({
        index: i,
        name: secName(b, o),
        virtSize: u32(b, o + 8) >>> 0,
        rva: u32(b, o + 12) >>> 0,
        rawSize: u32(b, o + 16) >>> 0,
        rawOff: u32(b, o + 20) >>> 0,
        chars,
        code: (chars & (SEC_CODE | SEC_EXECUTE)) !== 0,
        data: (chars & (SEC_INIT | SEC_UNINIT | SEC_WRITE)) !== 0,
        executable: (chars & SEC_EXECUTE) !== 0,
        writable: (chars & SEC_WRITE) !== 0,
      });
    }
    return secs;
  }

  /* Каталог релокаций: entry #5 в DataDirectory. */
  function pickReloc(info, dirOff, numDirs) {
    if (numDirs > 5) {
      info.relocRva = u32(info._b, dirOff + 5 * 8) >>> 0;
      info.relocSize = u32(info._b, dirOff + 5 * 8 + 4) >>> 0;
    }
    delete info._b;
  }

  /* ------------------------------- PE -------------------------------- */
  function parsePe(b, off) {
    if (off + 0x40 > b.length) throw PeError('PE: truncated DOS header');
    if (u16(b, off) !== 0x5a4d) throw PeError('PE: missing MZ signature (0x5A4D)');
    const lfanew = u32(b, off + 0x3c) >>> 0;
    const nt = off + lfanew;
    if (nt + 24 > b.length) throw PeError('PE: e_lfanew outside the image (0x' + lfanew.toString(16) + ')');
    if (u32(b, nt) >>> 0 !== 0x00004550) throw PeError('PE: missing PE\\0\\0 signature');

    const machine = u16(b, nt + 4);
    const numSec = u16(b, nt + 6);
    const sizeOpt = u16(b, nt + 20);
    const opt = nt + 24;
    if (opt + sizeOpt > b.length) throw PeError('PE: optional header outside the image');
    const magic = u16(b, opt);
    const plus = magic === 0x20b;
    if (!plus && magic !== 0x10b) throw PeError('PE: magic optional header 0x' + magic.toString(16) + ' (expected 0x10b/0x20b)');
    if (machine !== 0x8664 && machine !== 0x14c)
      throw PeError('PE: unsupported machine 0x' + machine.toString(16));

    const info = {
      kind: plus ? 'pe32+' : 'pe32',
      te: false,
      machine, machineName: MACHINES[machine] || ('0x' + machine.toString(16)),
      numberOfSections: numSec,
      characteristics: u16(b, nt + 22),
      entryRva: u32(b, opt + 16) >>> 0,
      baseOfCode: u32(b, opt + (plus ? 44 : 40)) >>> 0,
      imageBase: plus ? u64(b, opt + 24) : (u32(b, opt + 28) >>> 0),
      sectionAlignment: u32(b, opt + 32) >>> 0,
      fileAlignment: u32(b, opt + 36) >>> 0,
      sizeOfImage: u32(b, opt + 56) >>> 0,
      sizeOfHeaders: u32(b, opt + 60) >>> 0,
      subsystem: u16(b, opt + 68),
      subsystemName: SUBSYSTEM_NAMES[u16(b, opt + 68)] || '?',
      dllCharacteristics: u16(b, opt + 70),
      sections: parseSections(b, opt + sizeOpt, numSec),
      relocRva: 0, relocSize: 0,
    };
    const numDirs = u32(b, opt + (plus ? 108 : 92)) >>> 0;
    const dirOff = opt + (plus ? 112 : 96);
    info._b = b;
    pickReloc(info, dirOff, numDirs);
    if (info.sizeOfImage === 0)
      throw PeError('PE: SizeOfImage == 0');
    return info;
  }
  /* ------------------------------- TE -------------------------------- */
  /* EFI_TE_IMAGE_HEADER (BaseTools/Source/C/Include/Common/PeTe.h):
     0  u16 Signature 'VZ' | 2 u16 Machine | 4 u8 NumSections | 5 u8 Subsystem
     6  u16 StrippedSize | 8 u32 AddressOfEntryPoint | 12 u32 ImageBase
     16 u64 DataBase(=FixupDataRva) | 24 u32 RelocDirRva | 28 u32 RelocDirSize
     32 секции (40 байт). RVA секций считаются с учётом откушенных заголовков:
     raw(файл) = rva - StrippedSize + sizeof(TE_HEADER)... в BasePeCoff.c:
     источник данных секции — смещение (VirtualAddress - StrippedSize) от
     начала TE-файла + уже без NT-заголовков; грузим по правилам PeCoffLoader. */
  function parseTe(b, off) {
    if (off + 32 > b.length) throw PeError('TE: truncated header');
    if (u16(b, off) !== 0x5a56) throw PeError('TE: missing VZ signature (0x5A56)');
    const machine = u16(b, off + 2);
    if (machine !== 0x8664 && machine !== 0x14c)
      throw PeError('TE: unsupported machine 0x' + machine.toString(16));
    const numSec = u8(b, off + 4);
    const info = {
      kind: 'te',
      te: true,
      machine, machineName: MACHINES[machine] || ('0x' + machine.toString(16)),
      numberOfSections: numSec,
      strippedSize: u16(b, off + 6),
      entryRva: u32(b, off + 8) >>> 0,
      imageBase: u32(b, off + 12) >>> 0,
      fixupDataRva: u64(b, off + 16),
      relocRva: u32(b, off + 24) >>> 0,
      relocSize: u32(b, off + 28) >>> 0,
      subsystem: u8(b, off + 5),
      subsystemName: SUBSYSTEM_NAMES[u8(b, off + 5)] || '?',
      sectionAlignment: 0x1000, fileAlignment: 0x20,
      sections: parseSections(b, off + 32, numSec),
    };
    /* SizeOfImage и SizeOfHeaders как в PeCoffLoaderGetImageInfo для TE: */
    let end = 0;
    for (const s of info.sections)
      end = Math.max(end, s.rva + Math.max(s.virtSize, s.rawSize));
    info.sizeOfImage = alignUp(end, 0x1000);
    info.sizeOfHeaders = 32; // самого TE-заголовка; MS-DOS/NT уже откушены
    info.baseOfCode = info.sections.length ? info.sections[0].rva : 0;
    return info;
  }

  function parseAny(b, off = 0) {
    if (u16(b, off) === 0x5a4d) return parsePe(b, off);
    if (u16(b, off) === 0x5a56) return parseTe(b, off);
    throw PeError('Not a PE (MZ) nor TE (VZ) image at offset 0x' + off.toString(16));
  }

  /* RVA -> смещение в исходном образе (для чтения данных до загрузки). */
  function rvaToRaw(info, rva) {
    if (!info.te) {
      if (rva < info.sizeOfHeaders) return rva; // заголовки лежат в начале файла
      for (const s of info.sections)
        if (rva >= s.rva && rva < s.rva + Math.max(s.virtSize, s.rawSize))
          return s.rawOff + (rva - s.rva);
    } else {
      // TE: файл == образ со сдвигом StrippedSize (заголовки откушены)
      if (rva >= info.strippedSize) return rva - info.strippedSize;
    }
    return -1;
  }

  /* --------------------- отображение в память гостя ------------------- */
  /* mem — объект GuestMemory (memory.js): writeBytes/fill/writeU* и т.п.
   * raw/rawOff — байты образа (PE32-секция FFS). loadAddr — куда грузим.
   * delta = loadAddr - imageBase; при delta==0 релокации не нужны. */
  function loadToMemory(mem, info, raw, rawOff, loadAddr) {
    // 1) образ целиком обнуляется (BSS/выравнивание), затем заголовки
    mem.fillMem(loadAddr, 0, info.sizeOfImage);
    if (!info.te) {
      mem.writeBytes(loadAddr, raw.subarray(rawOff, rawOff + Math.min(info.sizeOfHeaders,
        raw.length - rawOff)));
    } else {
      // TE: как в ImageLoader.c — первые StrippedSize байт TE-файла (сам TE-заголовок)
      // кладутся на место откушенных MS-DOS/NT заголовков.
      mem.writeBytes(loadAddr, raw.subarray(rawOff,
        rawOff + Math.min(info.strippedSize, raw.length - rawOff)));
    }
    // 2) секции
    for (const s of info.sections) {
      const srcLen = s.rawSize;
      if (srcLen > 0) {
        const src = info.te
          ? raw.subarray(rawOff + s.rva - info.strippedSize,
                         rawOff + s.rva - info.strippedSize + srcLen)
          : raw.subarray(rawOff + s.rawOff, rawOff + s.rawOff + srcLen);
        mem.writeBytes(loadAddr + s.rva, src);
      }
      // virtSize > rawSize (BSS) уже обнулён fillMem'ом
    }
    // 3) релокации
    const delta = loadAddr - info.imageBase;
    if (delta !== 0 && info.relocSize > 0)
      relocateInMemory(mem, info, loadAddr, delta);
    return { entry: loadAddr + info.entryRva, imageBase: loadAddr, delta };
  }

  /* ---------------------------- релокации ----------------------------- */
  /* Блоки IMAGE_BASE_RELOCATION {u32 PageRva; u32 BlockSize} + u16 записи
     (type<<12 | offset). Типы x64/IA32: 0 abs, 1 high, 2 low, 3 high_low,
     10 dir64. Читаем/пишем напрямую из памяти гостя по loadAddr+rva. */
  function relocateInMemory(mem, info, loadAddr, delta) {
    let p = loadAddr + info.relocRva;
    const end = p + info.relocSize;
    let applied = 0, skipped = 0;
    while (p + 8 <= end) {
      const pageRva = mem.readU32(p);
      const blockEnd = p + (mem.readU32(p + 4) >>> 0);
      if (blockEnd <= p + 8 || blockEnd > end) break;
      for (let q = p + 8; q + 2 <= blockEnd; q += 2) {
        const e = mem.readU16(q);
        const type = e >> 12, offs = e & 0xfff;
        const addr = loadAddr + pageRva + offs;
        switch (type) {
          case REL.ABSOLUTE: break;
          case REL.DIR64: {
            const v = mem.readU64(addr);                 // BigInt
            mem.writeU64(addr, (v + BigInt(delta)) & 0xFFFFFFFFFFFFFFFFn);
            applied++; break;
          }
          case REL.HIGH_LOW: {
            const highDelta = (delta + 0x8000) >> 16;
            const lowDelta = delta & 0xffff;
            mem.writeU16(addr + 2, (mem.readU16(addr + 2) + highDelta) & 0xffff);
            mem.writeU16(addr, (mem.readU16(addr) + lowDelta) & 0xffff);
            applied++; break;
          }
          case REL.HIGH: {
            const highDelta = (delta + 0x8000) >> 16;
            mem.writeU16(addr, (mem.readU16(addr) + highDelta) & 0xffff);
            applied++; break;
          }
          case REL.LOW:
            mem.writeU16(addr, (mem.readU16(addr) + delta) & 0xffff);
            applied++; break;
          default:
            skipped++; // HIGH_ADJ и пр. (IA64) — не поддерживается
        }
      }
      p = blockEnd;
    }
    return { applied, skipped };
  }

  /* Текстовое описание образа (отладка). */
  function describe(info) {
    const L = [];
    L.push(info.kind + ' | ' + info.machineName + ' | entry=0x' + info.entryRva.toString(16) +
      ' | imageBase=0x' + info.imageBase.toString(16) +
      ' | sizeOfImage=0x' + info.sizeOfImage.toString(16) +
      ' | reloc=0x' + (info.relocRva || 0).toString(16) + '+0x' + (info.relocSize || 0).toString(16) +
      ' | ' + info.subsystemName);
    for (const s of info.sections)
      L.push('  ' + (s.name + '\0'.repeat(0)).padEnd(9) +
        ' rva=0x' + s.rva.toString(16).padEnd(7) +
        ' vsz=0x' + s.virtSize.toString(16).padEnd(7) +
        ' raw=0x' + s.rawOff.toString(16).padEnd(7) +
        ' rsz=0x' + s.rawSize.toString(16).padEnd(7) +
        (s.code ? 'C' : '-') + (s.data ? 'D' : '-') + (s.writable ? 'W' : '-'));
    return L.join('\n');
  }

  const Pe = {
    PeError, MACHINES, REL, SUBSYSTEM_NAMES,
    parsePe, parseTe, parseAny, rvaToRaw,
    loadToMemory, relocateInMemory, describe,
    alignUp,
  };
  global.Pe = Pe;
  if (typeof module !== 'undefined' && module.exports) module.exports = Pe;
})(typeof window !== 'undefined' ? window : globalThis);

