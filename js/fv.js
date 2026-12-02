/* js/fv.js — парсер FD → Firmware Volume → FFS-файлы → секции.
 *
 * Логика один-в-один по:
 *  - MdeModulePkg/Core/Pei/FwVol/FwVol.c   (FindFileEx, GetFileState, контрольные суммы);
 *  - MdeModulePkg/Core/Dxe/SectionExtraction/CoreSectionExtraction.c (разбор секций:
 *    COMPRESSION / GUID_DEFINED открывают ВЛОЖЕННЫЙ ПОТОК СЕКЦИЙ, FV_IMAGE — вложенный FV);
 *  - MdeModulePkg/Library/LzmaCustomDecompressLib/GuidedSectionExtraction.c
 *    (LZMA/LZMA-F86 guided: поток = данные от DataOffset до SECTION_SIZE).
 *
 * Модель данных:
 *   parseFd(bytes) -> { volumes: [FvVolume], notes: [] }
 *   FvVolume = { шапка FV, BlockMap, extHeader, files: [FfsFile], stats, errors }
 *   FfsFile    = { GUID, тип, состояние, контрольные суммы, sections: [FvSection] }
 *   FvSection  = { тип, размер, typed-поля; для инкапсулирующих — children: [FvSection] }
 *
 * Разметка смещений: у утробных потоков (распакованных) смещения свои, метка
 * «where» вида «FD@0x123000» указывает, где лежит исходный буфер.
 */
(function (global) {
  'use strict';

  /* Зависимости: браузер — script-level глобалы guids.js (порядок:
     constants-data.js → guids.js → guids-data.js); Node — require(). */
  const API = (typeof guidName === 'function')
    ? { guidFromBytes, guidName, guidLabel, guidShortName, guidPretty,
        FV_FILETYPE, SECTION_TYPE, DEPEX_OPCODE, fvAttributesString, EFI }
    : require('./guids.js');
  const LZMA = global.Lzma || (typeof require === 'function' ? require('./lzma.js') : null);
  const TIANO = global.Tiano || (typeof require === 'function' ? require('./tiano.js') : null);

  /* ---------------- Константы (PiFirmwareVolume.h / PiFirmwareFile.h) ----------- */

  const FVH_SIGNATURE = 0x4856465F;            // SIGNATURE_32('_','F','V','H') = "_FVH"
  const GUID_FFS2 = '8C8CE578-8A3D-4F1C-9935-896185C32DD3';
  const GUID_FFS3 = '5473C07A-3DCB-4DCA-BD6F-1E9689E7349A';
  const GUID_NV_DATA = 'FFF12B8D-7696-4C8B-A985-2747075B4F50';  // gEfiSystemNvDataFvGuid
  const GUID_LZMA = 'EE4E5898-3914-4259-9D6E-DC7BD79403CF';     // LZMA_CUSTOM_DECOMPRESS_GUID
  const GUID_LZMA_F86 = 'D42AE6BD-1352-4BFB-909A-CA72A6EAE889'; // LZMAF86_CUSTOM_DECOMPRESS_GUID

  /* Состояния FFS-файла (EFI_FILE_*) */
  const FILE_HEADER_CONSTRUCTION = 0x01, FILE_HEADER_VALID = 0x02, FILE_DATA_VALID = 0x04,
        FILE_MARKED_FOR_UPDATE = 0x08, FILE_DELETED = 0x10, FILE_HEADER_INVALID = 0x20;
  const STATE_NAMES = { 0: 'FREE/ERASED', 1: 'HEADER_CONSTRUCTION', 2: 'HEADER_VALID',
                        4: 'DATA_VALID', 8: 'MARKED_FOR_UPDATE', 16: 'DELETED', 32: 'HEADER_INVALID' };

  /* Атрибуты FFS-файла (FFS_ATTRIB_*) */
  const ATTR_LARGE_FILE = 0x01, ATTR_DATA_ALIGNMENT = 0x38, ATTR_DATA_ALIGNMENT2 = 0x80,
        ATTR_CHECKSUM = 0x40;
  const FFS_FIXED_CHECKSUM = 0xAA;             // FFS_FIXED_CHECKSUM
  const FFS_HDR_SIZE = 24;                     // sizeof(EFI_FFS_FILE_HEADER)
  const FFS_HDR2_SIZE = 32;                    // sizeof(EFI_FFS_FILE_HEADER2) (с ExtendedSize)
  const FILE_ALIGN = 8;                        // GET_OCCUPIED_SIZE(FileLength, 8)

  /* Атрибуты EFI_SECTION_GUID_DEFINED */
  const GUIDED_PROCESSING_REQUIRED = 0x01, GUIDED_AUTH_STATUS_VALID = 0x02;
  const FVB2_ERASE_POLARITY = 0x800;           // EFI_FVB2_ERASE_POLARITY

  const MAX_DEPTH = 8;                         // предельная вложенность FV/потоков
  const MAX_DECOMPRESS = 64 << 20;             // защита от раздувания (>64 МБ не распаковываем)

  /* ------------------------------ Читалки --------------------------------------- */

  const u8 = (b, o) => b[o];
  const u16 = (b, o) => (b[o] | (b[o + 1] << 8)) >>> 0;
  const u24 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) >>> 0;
  const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  const u64n = (b, o) => u32(b, o) + u32(b, o + 4) * 4294967296;   // Number (в пределах 2^53)

  const hex = (n) => '0x' + BigInt(n).toString(16).toUpperCase();
  const alignUp = (n, a) => (n + a - 1) & ~(a - 1);

  function sum8(b, off, len) { let s = 0; for (let i = 0; i < len; i++) s = (s + b[off + i]) & 0xff; return s; }
  /* CalculateCheckSum8 (BaseLib): значение, дополняющее сумму байтов до 0. */
  const checkSum8 = (b, off, len) => (-sum8(b, off, len)) & 0xff;
  /* Сумма 16-битных слов (для контрольной суммы шапки FV: полный цикл == 0). */
  function sum16(b, off, len) { let s = 0; for (let i = 0; i + 1 < len; i += 2) s = (s + u16(b, off + i)) & 0xffff; return s; }

  function utf16(b, off, byteLen) {
    let s = '';
    for (let i = 0; i + 1 < byteLen; i += 2) {
      const c = u16(b, off + i);
      if (c === 0) break;
      s += String.fromCharCode(c);
    }
    return s;
  }

  const fileTypeName = (t) => (API.FV_FILETYPE[t] || ('TYPE_' + t)).replace(/^EFI_FV_FILETYPE_/, '');
  const sectionTypeName = (t) => (API.SECTION_TYPE[t] || ('SECTION_0x' + t.toString(16))).replace(/^EFI_SECTION_/, '');

  /* --------------------------- Шапка Firmware Volume ----------------------------- */

  /* EFI_FIRMWARE_VOLUME_HEADER (PiFirmwareVolume.h, sizeof без BlockMap = 56):
     ZeroVector[16] @0, FileSystemGuid @16, FvLength(u64) @32, Signature(u32) @40,
     Attributes(u32) @44, HeaderLength(u16) @48, Checksum(u16) @50,
     ExtHeaderOffset(u16) @52, Reserved(u8) @54, Revision(u8) @55, BlockMap[] @56. */
  function parseFvHeader(b, off) {
    const h = {
      fsGuid: API.guidFromBytes(b, off + 16),
      fvLength: u64n(b, off + 32),
      signature: u32(b, off + 40),
      attributes: u32(b, off + 44),
      headerLength: u16(b, off + 48),
      checksum: u16(b, off + 50),
      extHeaderOffset: u16(b, off + 52),
      reserved: u8(b, off + 54),
      revision: u8(b, off + 55),
    };
    h.signatureOk = h.signature === FVH_SIGNATURE;
    h.checksumOk = h.headerLength >= 56 && sum16(b, off, h.headerLength) === 0;
    h.erasePolarity = (h.attributes & FVB2_ERASE_POLARITY) ? 1 : 0;
    h.align = 1 << ((h.attributes & 0x001F0000) >>> 16);
    h.weakAlignment = !!(h.attributes & 0x80000000);
    h.attributesStr = API.fvAttributesString(h.attributes);

    /* BlockMap: пары {NumBlocks, BlockLength}, терминатор {0,0}; лежит в хвосте шапки. */
    h.blockMap = [];
    let total = 0;
    for (let p = off + 0x38; p + 8 <= off + h.headerLength; p += 8) {
      const blocks = u32(b, p), blkLen = u32(b, p + 4);
      if (blocks === 0 && blkLen === 0) break;
      h.blockMap.push({ blocks, blkLen, bytes: blocks * blkLen });
      total += blocks * blkLen;
    }
    h.blockMapTotal = total;
    h.blockMapOk = total === h.fvLength;
    return h;
  }

  /* EFI_FIRMWARE_VOLUME_EXT_HEADER: FvName(GUID) @0, ExtHeaderSize(u32) @16,
     далее TLV-записи EFI_FIRMWARE_VOLUME_EXT_ENTRY { Type u16, Size u16, Data[] }. */
  const FV_EXT_ENTRY_TYPES = {
    0x0001: 'EFI_FV_EXT_TYPE_OEM_TYPE', 0x0002: 'EFI_FV_EXT_TYPE_INTEL_VPD',
    0x0003: 'EFI_FV_EXT_TYPE_INTEL_ME', 0x0004: 'EFI_FV_EXT_TYPE_INTEL_CPU',
  };
  function parseExtHeader(b, off) {
    const size = u32(b, off + 16);
    const ext = { fvName: API.guidFromBytes(b, off), fvNameLabel: '', size, entries: [] };
    ext.fvNameLabel = API.guidName(ext.fvName);
    let p = off + 20;
    const end = off + size;
    while (p + 4 <= end) {
      const type = u16(b, p), esize = u16(b, p + 2);
      if (esize < 4 || p + esize > end) break;
      ext.entries.push({ type, typeName: FV_EXT_ENTRY_TYPES[type] || ('TYPE_' + type), size: esize });
      p += esize;
    }
    return ext;
  }

  /* --------------------------- Скан FD на предмет FV ---------------------------- */

  /* Ищем подпись "_FVH" (u32 @ header+40) и проверяем шапку. Возвращаем массив
     { off, header } по невозрастающим неперекрывающимся начал. knownOnly: считать
     FV только известные файловые системы (FFS2/FFS3) + NV-хранилище. */
  function findVolumes(b, opts = {}) {
    const knownOnly = opts.knownOnly !== false;
    const found = [];
    let nextStart = 0;
    for (let i = 40; i + 4 <= b.length; i++) {
      if (u32(b, i) !== FVH_SIGNATURE) continue;
      const off = i - 40;
      if (off < nextStart) continue;
      const h = parseFvHeader(b, off);
      if (!h.signatureOk || !h.checksumOk || h.headerLength < 56) continue;
      const known = (h.fsGuid === GUID_FFS2 || h.fsGuid === GUID_FFS3 || h.fsGuid === GUID_NV_DATA);
      if (knownOnly && !known) continue;
      if (h.fvLength < h.headerLength || off + h.fvLength > b.length) {
        found.push({ off, header: h, note: 'FvLength beyond the image' });
        continue;
      }
      found.push({ off, header: h });
      nextStart = off + h.fvLength;
    }
    return found;
  }

  /* ------------------------------ Обход FFS-файлов ------------------------------- */

  /* GetFileState (FwVol.c): состояние — старший установленный бит State
     (с учётом полярности стирания). State в EFI_FFS_FILE_HEADER на @0x17. */
  function getFileState(polarity, b, off) {
    let st = b[off + 0x17];
    if (polarity !== 0) st = (~st) & 0xff;
    let bit = 0x80;
    while (bit !== 0 && (bit & st) === 0) bit >>= 1;
    return bit;
  }

  /* CalculateHeaderChecksum (FwVol.c): сумма 24 (для FFS2-file) или 32 байт
     (если LARGE_FILE) с обнулёнными State и Checksum.File; 0 == хорошо. */
  function headerChecksum(b, off, isFile2) {
    const len = isFile2 ? FFS_HDR2_SIZE : FFS_HDR_SIZE;
    let s = 0;
    for (let i = 0; i < len; i++) {
      if (i === 0x11 || i === 0x17) continue;   // IntegrityCheck.Checksum.File и State
      s = (s + b[off + i]) & 0xff;
    }
    return s;
  }

  const isFile2 = (b, off) => (b[off + 0x13] & ATTR_LARGE_FILE) !== 0;
  const fileSize = (b, off) => (isFile2(b, off) ? u64n(b, off + 24) : u24(b, off + 0x14));

  /* Обход как в FindFileEx(... EFI_FV_FILETYPE_ALL): идём по файлам,
     классифицируем по состоянию, собираем всё (включая PAD/DELETED). */
  function walkFiles(b, vol, opts) {
    const files = [], invalid = [], notes = [];
    const dataEnd = vol.off + vol.fvLength;
    let pos = vol.dataStart;
    let idx = 0;

    while (pos < dataEnd - FFS_HDR_SIZE) {
      const st = getFileState(vol.erasePolarity, b, pos);
      const f2 = isFile2(b, pos);

      if (st === FILE_HEADER_CONSTRUCTION || st === FILE_HEADER_INVALID) {
        invalid.push({ off: pos, state: st, stateName: STATE_NAMES[st] });
        pos += f2 ? FFS_HDR2_SIZE : FFS_HDR_SIZE;
        continue;
      }

      if (st === FILE_DATA_VALID || st === FILE_MARKED_FOR_UPDATE || st === FILE_DELETED) {
        const len = fileSize(b, pos);
        if (len < (f2 ? FFS_HDR2_SIZE : FFS_HDR_SIZE) || pos + len > dataEnd) {
          notes.push('File @' + hex(pos) + ': invalid Size=' + hex(len) + ', scan stopped');
          break;
        }
        const occupied = alignUp(len, FILE_ALIGN);
        if (st !== FILE_DELETED) {
          const f = buildFile(b, vol, pos, len, occupied, idx++, opts);
          if (f) files.push(f);
        } else {
          files.push({
            off: pos, index: idx++, size: len, occupied, deleted: true,
            state: st, stateName: 'DELETED',
            guid: API.guidFromBytes(b, pos), name: API.guidName(API.guidFromBytes(b, pos)),
            type: b[pos + 0x12], typeName: fileTypeName(b[pos + 0x12]),
            attributes: b[pos + 0x13], sections: [],
          });
        }
        pos += occupied;
        continue;
      }

      /* HEADER_VALID без DATA_VALID, либо состояние 0 (стёртая область) — останов. */
      notes.push('Scan stopped at @' + hex(pos) + ' (state ' + (STATE_NAMES[st] || st) + ')');
      break;
    }
    return { files, invalid, notes };
  }

  /* Один FFS-файл: поля + контрольные суммы + дерево секций. */
  function buildFile(b, vol, off, len, occupied, index, opts) {
    const f2 = isFile2(b, off);
    const guid = API.guidFromBytes(b, off);
    const attributes = b[off + 0x13];
    const type = b[off + 0x12];
    const st = getFileState(vol.erasePolarity, b, off);
    const f = {
      off, index, guid, name: API.guidName(guid),
      type, typeName: fileTypeName(type),
      attributes, size: len, occupied, isFile2: f2,
      state: st, stateName: STATE_NAMES[st] || String(st),
      deleted: false,
      checksumField: b[off + 0x11],   // IntegrityCheck.Checksum.File (union: +0x10 Header, +0x11 File)
      buf: b,                         // байты FD/тома; off — относительное смещение в нём
      alignment: 1 << ((attributes & ATTR_DATA_ALIGNMENT) >>> 3) << ((attributes & ATTR_DATA_ALIGNMENT2) ? 1 : 0),
      errors: [], sections: [],
    };
    f.headerChecksum = headerChecksum(b, off, f2);
    f.headerChecksumOk = f.headerChecksum === 0;
    if (!f.headerChecksumOk) f.errors.push('checksum: FFS file header mismatch (0x' + f.headerChecksum.toString(16) + ')');

    /* Data checksum: фикс. 0xAA, либо дополняющая сумма тела файла при ATTR_CHECKSUM. */
    const dataOff = off + (f2 ? FFS_HDR2_SIZE : FFS_HDR_SIZE);
    const dataLen = len - (f2 ? FFS_HDR2_SIZE : FFS_HDR_SIZE);
    const expected = (attributes & ATTR_CHECKSUM) ? checkSum8(b, dataOff, dataLen) : FFS_FIXED_CHECKSUM;
    f.dataChecksumOk = f.checksumField === expected;
    f.checksumComputed = expected;
    if (!f.dataChecksumOk) f.errors.push('checksum: file data (field 0x' + f.checksumField.toString(16) +
      ', expected 0x' + expected.toString(16) + ')');

    if (opts.sections !== false) {
      f.sections = parseSectionStream(b, dataOff, off + len,
        { depth: 1, where: 'FD@' + hex(off), absBase: vol.absBase, errors: f.errors });
      /* conveniences для UI/PEI: имя из UI, версия, depex */
      const ui = findSection(f.sections, 0x15);
      if (ui) f.ui = ui.stringValue;
      const ver = findSection(f.sections, 0x14);
      if (ver) f.version = ver.major + '.' + ver.minor;
      const dep = findSection(f.sections, 0x1b) || findSection(f.sections, 0x13);
      if (dep) f.depex = dep.expression;
    }
    f.displayName = f.ui || f.name || f.guid;
    return f;
  }

  /* Первый секционный узел заданного типа (в т.ч. во вложенных потоках). */
  function findSection(sections, type) {
    for (const s of sections || []) {
      if (s.type === type) return s;
      const c = findSection(s.children, type);
      if (c) return c;
    }
    return null;
  }

  /* Все секционные узлы заданного типа (рекурсивно по вложенным потокам). */
  function findSections(sections, type, acc = []) {
    for (const s of sections || []) {
      if (s.type === type) acc.push(s);
      findSections(s.children, type, acc);
    }
    return acc;
  }

  /* Байты данных секции (s.buf — её собственный буфер: FD или поток распаковки). */
  function sectionBytes(s) { return s.buf.subarray(s.dataOff, s.dataOff + s.dataLen); }

  /* ------------------------------- Volume --------------------------------------- */

  function parseVolume(bytes, off, opts = {}) {
    const errors = [];
    const h = parseFvHeader(bytes, off);
    const vol = Object.assign({ off, bytes: null, errors, kind: 'fv' }, h);
    vol.where = opts.where || ('FD@' + hex(off));
    vol.absBase = opts.absBase !== undefined ? opts.absBase : off;

    if (h.fsGuid === GUID_FFS2) vol.fsName = 'FFS2';
    else if (h.fsGuid === GUID_FFS3) vol.fsName = 'FFS3';
    else if (h.fsGuid === GUID_NV_DATA) { vol.fsName = 'NV_DATA'; vol.kind = 'nvdata'; }
    else vol.fsName = 'UNKNOWN';
    vol.fsGuidLabel = API.guidPretty(h.fsGuid);
    vol.name = (h.extHeaderOffset ? '' : '') || vol.fsName;

    if (!h.signatureOk) errors.push('header signature is not "_FVH"');
    if (!h.checksumOk) errors.push('FV header checksum mismatch');
    if (!h.blockMapOk) errors.push('BlockMap: block total ' + hex(h.blockMapTotal) + ' != FvLength ' + hex(h.fvLength));

    /* Extended header (FV name по GUID, FFS3/GenFv его кладут). */
    vol.extHeader = null;
    if (h.extHeaderOffset !== 0) {
      try {
        vol.extHeader = parseExtHeader(bytes, off + h.extHeaderOffset);
        vol.name = vol.extHeader.fvNameLabel || vol.extHeader.fvName;
        vol.nameGuid = vol.extHeader.fvName;
      } catch (e) { errors.push('extHeader: ' + e.message); }
    }

    /* Начало данных: 8-выровненный адрес после extHeader (или после шапки). */
    vol.dataStart = off + (h.extHeaderOffset !== 0
      ? alignUp(h.extHeaderOffset + (vol.extHeader ? vol.extHeader.size : 0), FILE_ALIGN)
      : alignUp(h.headerLength, FILE_ALIGN));

    vol.files = []; vol.invalidHeaders = []; vol.notes = [];
    if (vol.kind === 'nvdata') {
      vol.notes.push('variable FV (gEfiSystemNvDataFvGuid) — parsed by nv.js, not FFS');
    } else if (opts.files !== false) {
      if (opts.depth >= MAX_DEPTH) {
        errors.push('FV nesting depth > ' + MAX_DEPTH);
      } else {
        const w = walkFiles(bytes, vol, opts);
        vol.files = w.files; vol.invalidHeaders = w.invalid; vol.notes = w.notes;
      }
    }

    /* Статистика для сводок. */
    vol.stats = { files: vol.files.length, deleted: 0, byType: {}, sections: {} };
    for (const f of vol.files) {
      if (f.deleted) { vol.stats.deleted++; continue; }
      vol.stats.byType[f.typeName] = (vol.stats.byType[f.typeName] || 0) + 1;
      countSections(f.sections, vol.stats.sections);
    }
    return vol;
  }

  function countSections(sections, acc) {
    for (const s of sections || []) {
      acc[s.typeName] = (acc[s.typeName] || 0) + 1;
      countSections(s.children, acc);
    }
  }

  /* ------------------------------ Дерево секций ---------------------------------- */

  /* Поток секций: EFI_SECTION_HEADER { Size[3], Type }. Поддержка EFI_SECTION2
     (Size[0..1]==0xFF, полный u32-размер с 4-го байта заголовка => 8-байтный хидер). */
  function parseSectionStream(b, start, end, opts = {}) {
    const depth = opts.depth || 0;
    const where = opts.where || '';
    const errors = opts.errors || [];
    const out = [];
    let pos = start;
    while (pos + 4 <= end) {
      let size = u24(b, pos), hdrSize = 4;
      if (b[pos] === 0xFF && b[pos + 1] === 0xFF) { size = u32(b, pos + 2); hdrSize = 8; }
      const type = b[pos + 3];
      if (size < hdrSize || pos + size > end) {
        errors.push('sections[' + where + ']@+' + hex(pos - start) +
          ': corrupt section header (size=' + hex(size) + ', type=' + hex(type) + ')');
        break;
      }
      /* buf — буфер, в котором лежит секция: FD для верхнего уровня и поток
         распаковки для вложенных. Оффсеты секции относительны именно его. */
      const s = {
        off: pos, size, type, typeName: sectionTypeName(type), stream: where, buf: b,
        dataOff: pos + hdrSize, dataLen: size - hdrSize,
      };
      try {
        parseSectionBody(b, s, opts, errors);
      } catch (e) {
        s.status = 'error';
        errors.push('sections[' + where + ']@+' + hex(pos - start) + ' ' + s.typeName + ': ' + e.message);
      }
      out.push(s);
      pos += size;
    }
    return out;
  }

  function parseSectionBody(b, s, opts, errors) {
    const d = s.dataOff, n = s.dataLen, depth = opts.depth || 0, where = s.stream;
    switch (s.type) {
      case 0x15: /* EFI_SECTION_USER_INTERFACE */
        s.stringValue = utf16(b, d, n);
        break;

      case 0x14: /* EFI_SECTION_VERSION */
        if (n >= 4) { s.major = u16(b, d); s.minor = u16(b, d + 2); }
        break;

      case 0x1B: /* PEI_DEPEX */ case 0x13: /* DXE_DEPEX */ case 0x1C: /* MM_DEPEX */
        s.expression = decodeDepex(b, d, n);
        break;

      case 0x19: /* FREEFORM_SUBTYPE_GUID */
        if (n >= 16) { s.subTypeGuid = API.guidFromBytes(b, d); s.subTypeLabel = API.guidName(s.subTypeGuid); }
        break;

      case 0x18: /* EFI_SECTION_TE — полноценный разбор в pe.js; тут только Machine */
        s.teSignatureOk = (u16(b, d) === 0x4554);           // 'TE'
        s.machine = u16(b, d + 2);
        break;

      case 0x17: /* EFI_SECTION_FIRMWARE_VOLUME_IMAGE — вложенный FV */
        if (opts.fv !== false && depth + 1 < MAX_DEPTH) {
          s.fv = parseVolume(b, d, { depth: depth + 1, where: where + '/fv@' + hex(d), absBase: opts.absBase });
        } else s.status = 'fv-skipped';
        break;

      case 0x01: { /* EFI_SECTION_COMPRESSION — инкапсулированный поток секций */
        const sec2 = s.dataOff - s.off === 8;
        const uncompLen = sec2 ? u64n(b, s.off + 8) : u32(b, s.off + 4);
        const ctype = sec2 ? u8(b, s.off + 16) : u8(b, s.off + 8);
        const pOff = sec2 ? s.off + 17 : s.off + 9;
        const pLen = s.size - (pOff - s.off);
        s.uncompressedLength = uncompLen;
        s.compressionType = ctype;
        s.compressionTypeName = ctype === 0 ? 'NOT_COMPRESSED' : ctype === 1 ? 'STANDARD(Tiano)' : ('TYPE_' + ctype);
        let stream = null;
        if (uncompLen > MAX_DECOMPRESS) {
          s.status = 'too-large';
          errors.push('compression@' + where + ': UncompressedLength=' + hex(uncompLen) + ' too large');
        } else if (uncompLen === 0) {
          s.children = [];
        } else if (ctype === 0) {                      /* EFI_NOT_COMPRESSED — просто копия */
          if (pLen >= uncompLen) stream = b.subarray(pOff, pOff + uncompLen);
          else { s.status = 'corrupt'; errors.push('compression@' + where + ' payload smaller than UncompressedLength'); }
        } else if (ctype === 1) {                      /* EFI_STANDARD_COMPRESSION <-> EfiCompress (v1) */
          if (!TIANO) { s.status = 'no-decompressor'; errors.push('Tiano not loaded'); }
          else {
            stream = TIANO.uefiDecompress(b, pOff, pLen);
            if (stream.length !== uncompLen) {
              s.status = 'bad-size';
              errors.push('compression@' + where + ' decompressed ' + hex(stream.length) +
                ' != UncompressedLength ' + hex(uncompLen));
              stream = null;
            }
          }
        } else s.status = 'unsupported-algorithm';
        if (stream) s.children = parseSectionStream(stream, 0, stream.length,
          { depth: depth + 1, where: where + '/comp@' + hex(s.off), errors });
        break;
      }

      case 0x02: { /* EFI_SECTION_GUID_DEFINED — guided (LZMA/LZMA-F86) или поток на месте */
        s.sectionGuid = API.guidFromBytes(b, d);
        s.guidLabel2 = API.guidName(s.sectionGuid) || API.guidPretty(s.sectionGuid);
        s.dataOffsetField = u16(b, d + 16);
        s.guidedAttributes = u16(b, d + 18);
        const processingRequired = (s.guidedAttributes & GUIDED_PROCESSING_REQUIRED) !== 0;
        const hdrMin = (s.dataOff - s.off) + 20;       // GUID(16)+DataOffset(2)+Attributes(2) после заголовка
        const pOff = s.off + s.dataOffsetField;
        const pLen = s.size - s.dataOffsetField;
        if (s.dataOffsetField < hdrMin || pLen <= 0) { s.status = 'corrupt'; break; }
        if (s.sectionGuid === GUID_LZMA || s.sectionGuid === GUID_LZMA_F86) {
          if (!LZMA) { s.status = 'no-decompressor'; errors.push('Lzma not loaded'); break; }
          let stream = null;
          const u = LZMA.getUncompressedSize(b, pOff, pLen);
          if (u > MAX_DECOMPRESS) { s.status = 'too-large'; errors.push('guided@' + where + ': LZMA ' + hex(u) + ' over the limit'); break; }
          stream = (s.sectionGuid === GUID_LZMA_F86)
            ? LZMA.decompressGuidedF86(b, pOff, pLen) : LZMA.decompressGuided(b, pOff, pLen);
          s.decompressedSize = stream.length;
          s.children = parseSectionStream(stream, 0, stream.length,
            { depth: depth + 1, where: where + '/lzma@' + hex(s.off), errors });
        } else if (!processingRequired) {
          /* Нет extraction-протокола и PROCESSING_REQUIRED==0 — открыть поток прямо в буфере. */
          s.inPlace = true;
          s.children = parseSectionStream(b, pOff, s.off + s.size,
            { depth: depth + 1, where: where + '/gd@' + hex(s.off), errors });
        } else {
          s.status = 'needs-extraction-protocol';
        }
        break;
      }

      default: break;   /* PE32 / RAW / PAD / DISPOSABLE — листья */
    }
  }

  /* ------------------------------- DEPEX ----------------------------------------- */

  /* EFI_DEP_* поток (PiDependency.h) -> { ops: [...], text }. */
  function decodeDepex(b, off, len) {
    const ops = [];
    let i = 0, text = '';
    const add = (opName, guid) => {
      const item = { opName };
      if (guid) { item.guid = guid; item.guidName = API.guidShortName(guid) || guid; }
      ops.push(item);
      text += (text ? ' ' : '') + (guid ? (item.guidName || guid) : opName);
    };
    while (i < len) {
      const op = b[off + i];
      const name = (API.DEPEX_OPCODE[op] || ('OP_0x' + op.toString(16))).replace(/^EFI_DEP_/, '');
      if (op === 0 || op === 1 || op === 2) {           /* BEFORE / AFTER / PUSH: + GUID */
        if (i + 17 > len) { add('TRUNCATED'); break; }
        add(name, API.guidFromBytes(b, off + i + 1));
        i += 17;
      } else {
        add(name);
        i += 1;
        if (op === 8) break;                            /* EFI_DEP_END */
      }
    }
    return { ops, text };
  }

  /* ------------------------------- Верхний уровень -------------------------------- */

  /**
   * Разбор целого FD-образа (FV_RECOVERY.fd и т.п.).
   * @param {Uint8Array} bytes  содержимое .fd
   * @param {object} opts       { absBase — базовый адрес FD в памяти гостя,
   *                              sections: false — не разворачивать секции,
   *                              fv: false — не рекурсивить FV_IMAGE }
   */
  function parseFd(bytes, opts = {}) {
    const notes = [];
    const volumes = [];
    for (const cand of findVolumes(bytes)) {
      const v = parseVolume(bytes, cand.off,
        Object.assign({ depth: 0, absBase: (opts.absBase || 0) + cand.off, where: 'FD@' + hex(cand.off) }, opts));
      if (cand.note) v.notes.push(cand.note);
      volumes.push(v);
    }
    if (volumes.length === 0) notes.push('no FV with a "_FVH" signature and valid header found');
    return { volumes, notes };
  }

  /* Текстовая сводка (для консоли/отладки). */
  function summarize(result) {
    const pad = (s, w) => (s + ' '.repeat(w)).slice(0, w);
    const lines = [];
    const vols = Array.isArray(result) ? result : result.volumes;
    for (const v of vols) {
      lines.push(hex(v.off) + ' | ' + v.fsName + ' | ' + v.name + ' | ' + hex(v.fvLength) +
        (v.checksumOk ? '' : ' | HEADER CHECKSUM ERROR') +
        (v.blockMapOk ? '' : ' | BLOCKMAP!=' + hex(v.blockMapTotal)));
      for (const f of v.files) {
        if (f.deleted) { lines.push('   [DEL] ' + pad('', 20) + f.guid); continue; }
        lines.push('   ' + hex(v.off === 0 ? f.off : f.off).padStart(12) + ' ' +
          pad(f.typeName, 24) + pad(f.ui || '', 34) + f.name + ' ' + hex(f.size) +
          (f.headerChecksumOk && f.dataChecksumOk ? '' : ' [SUM!]') +
          (f.depex ? '  depex: ' + f.depex.text : ''));
      }
      for (const iv of v.invalidHeaders) lines.push('   [' + iv.stateName + '] @' + hex(iv.off));
      for (const e of v.errors) lines.push('   ! ' + e);
      for (const nn of v.notes) lines.push('   - ' + nn);
      if (v.extHeader && v.extHeader.entries.length)
        lines.push('   extHeader: ' + v.extHeader.fvName + ' entries=' + v.extHeader.entries.map((e) => e.typeName).join(','));
    }
    return lines.join('\n');
  }

  /* ---------------------------------- API ----------------------------------------- */

  const Fv = {
    FVH_SIGNATURE, GUID_FFS2, GUID_FFS3, GUID_NV_DATA, GUID_LZMA, GUID_LZMA_F86,
    FILE_HEADER_CONSTRUCTION, FILE_HEADER_VALID, FILE_DATA_VALID, FILE_MARKED_FOR_UPDATE,
    FILE_DELETED, FILE_HEADER_INVALID, STATE_NAMES,
    findVolumes, parseVolume, parseFd, parseSectionStream, decodeDepex,
    getFileState, headerChecksum, fileTypeName, sectionTypeName, findSection, findSections,
    sectionBytes, summarize,
  };

  global.Fv = Fv;
  if (typeof module !== 'undefined' && module.exports) module.exports = Fv;
})(typeof window !== 'undefined' ? window : globalThis);
