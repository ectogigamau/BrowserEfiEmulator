/* js/guids.js
 * GUID (EFI_GUID) + справочник имён и констант PI/UEFI.
 *
 * Значения НЕ набираются вручную: их вытаскивают из исходников edk2
 * генераторы tools/gen-guids.js и tools/gen-constants.js, результат —
 * js/guids-data.js и js/constants-data.js (подключаются в index.html
 * ПОСЛЕ этого файла; registerGuids() объявлен здесь).
 *
 * EFI_GUID в памяти: UINT32 Data1 (LE), UINT16 Data2 (LE), UINT16 Data3 (LE),
 * UINT8 Data4[8].
 */
'use strict';

/* ------------------------------------------------------------------ */
/* Преобразования GUID                                                 */
/* ------------------------------------------------------------------ */

/** Каноническая строка GUID из 16 байт Uint8Array. */
function guidFromBytes(b, off = 0) {
  const h = (v, n) => (v >>> 0).toString(16).toUpperCase().padStart(n, '0');
  const d1 = (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
  const d2 = b[off + 4] | (b[off + 5] << 8);
  const d3 = b[off + 6] | (b[off + 7] << 8);
  let tail = '';
  for (let i = 8; i < 16; i++) tail += h(b[off + i], 2);
  return `${h(d1, 8)}-${h(d2, 4)}-${h(d3, 4)}-${tail.slice(0, 4)}-${tail.slice(4)}`;
}

/** Строка "8C8CE578-8A3D-4F1C-9935-896185C32DD3" -> Uint8Array(16) (как в памяти). */
function guidToBytes(str) {
  const hex = String(str).replace(/[-{}]/g, '');
  if (hex.length !== 32) throw new Error('invalid GUID: ' + str);
  const out = new Uint8Array(16);
  const d1 = parseInt(hex.slice(0, 8), 16);
  const d2 = parseInt(hex.slice(8, 12), 16);
  const d3 = parseInt(hex.slice(12, 16), 16);
  out[0] = d1 & 0xff; out[1] = (d1 >>> 8) & 0xff; out[2] = (d1 >>> 16) & 0xff; out[3] = (d1 >>> 24) & 0xff;
  out[4] = d2 & 0xff; out[5] = (d2 >>> 8) & 0xff;
  out[6] = d3 & 0xff; out[7] = (d3 >>> 8) & 0xff;
  for (let i = 8; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const guidFromHex = guidToBytes;

/** GUID из C-инициализатора "{ 0xB958B78C, 0x1D3E, 0xEE40, { 0x8B, ... } }". */
function guidFromC(text) {
  const n = String(text).match(/0x[0-9a-fA-F]+/g);
  if (!n || n.length < 11) throw new Error('not a C GUID initializer');
  const v = n.map((x) => parseInt(x, 16));
  const hex =
    (v[0] >>> 0).toString(16).padStart(8, '0') +
    v[1].toString(16).padStart(4, '0') +
    v[2].toString(16).padStart(4, '0') +
    v.slice(3, 11).map((x) => (x & 0xff).toString(16).padStart(2, '0')).join('');
  return hex.slice(0, 8).toUpperCase() + '-' + hex.slice(8, 12).toUpperCase() + '-' +
    hex.slice(12, 16).toUpperCase() + '-' + hex.slice(16, 20).toUpperCase() + '-' +
    hex.slice(20, 32).toUpperCase();
}

/* ------------------------------------------------------------------ */
/* Реестр «GUID -> имя»                                                */
/* ------------------------------------------------------------------ */

const GUID_NAMES = new Map();      // GUID (верхний регистр) -> имя символа из edk2

function registerGuids(map) {
  for (const [name, guid] of Object.entries(map)) GUID_NAMES.set(String(guid).toUpperCase(), name);
}

/** Имя символа edk2 для GUID, либо '' если неизвестен. */
function guidName(guid) { return GUID_NAMES.get(String(guid).toUpperCase()) || ''; }

/** Короткая подпись для интерфейсов: "gEfiPeiLoadFilePpiGuid" или "<GUID>". */
function guidLabel(guid) { return guidName(guid) || String(guid).toUpperCase(); }

/** Короткое «человеческое» имя (без префикса gEfi/Guid) для заголовков. */
function guidShortName(guid) {
  const n = guidName(guid);
  if (!n) return String(guid).toUpperCase();
  return n.replace(/^gEfi/, '').replace(/^gEdkii/, 'Edkii').replace(/(Protocol|Ppi)Guid$/, '')
    .replace(/_GUID$/, '').replace(/^(EFI|EMU)_/, '');
}

/* ------------------------------------------------------------------ */
/* Числовые константы PI/UEFI (из constants-data.js)                   */
/* ------------------------------------------------------------------ */

const hasGen = (v) => typeof v !== 'undefined';

const FV_FILETYPE = hasGen(GEN_FV_FILETYPE) ? GEN_FV_FILETYPE : {};
const SECTION_TYPE = hasGen(GEN_SECTION_TYPE) ? GEN_SECTION_TYPE : {};
const DEPEX_OPCODE = hasGen(GEN_DEPEX_OPCODE) ? GEN_DEPEX_OPCODE : {};
const HOB_TYPE = hasGen(GEN_HOB_TYPE) ? GEN_HOB_TYPE : {};
const FV_ATTRIBUTES = hasGen(GEN_FV_ATTRIBUTES) ? GEN_FV_ATTRIBUTES : {};
const PPI_DESCRIPTOR = hasGen(GEN_PPI_DESCRIPTOR) ? GEN_PPI_DESCRIPTOR : {};
const BOOT_MODE = hasGen(GEN_BOOT_MODE) ? GEN_BOOT_MODE : {};
const TPL = hasGen(GEN_TPL) ? GEN_TPL : {};
const MEMORY_TYPE = hasGen(GEN_ENUM_EFI_MEMORY_TYPE) ? GEN_ENUM_EFI_MEMORY_TYPE : {};
const ALLOCATE_TYPE = hasGen(GEN_ENUM_EFI_ALLOCATE_TYPE) ? GEN_ENUM_EFI_ALLOCATE_TYPE : {};
const LOCATE_SEARCH_TYPE = hasGen(GEN_ENUM_EFI_LOCATE_SEARCH_TYPE) ? GEN_ENUM_EFI_LOCATE_SEARCH_TYPE : {};

/* EFI_RESOURCE_*: только типы ресурсов (атрибуты в генераторе попали в ту же
   группу — отсекаем их по имени). */
const RESOURCE_TYPE = {};
if (hasGen(GEN_RESOURCE_TYPE)) {
  const isType = /^EFI_RESOURCE_(SYSTEM_MEMORY|MEMORY_MAPPED_IO|IO$|FIRMWARE_DEVICE|MEMORY_MAPPED_IO_PORT|MEMORY_RESERVED|IO_RESERVED|MEMORY_UNACCEPTED|MAX_MEMORY_TYPE)$/;
  for (const [v, n] of Object.entries(GEN_RESOURCE_TYPE)) if (isType.test(n)) RESOURCE_TYPE[v] = n;
}

/** Строка с разбором бит атрибутов FV (EFI_FVB2_*). */
function fvAttributesString(attr) {
  const parts = [];
  const mask = FV_ATTRIBUTES['2031616'] !== undefined ? 0x001F0000 : 0x001F0000; // EFI_FVB2_ALIGNMENT
  for (const [v, name] of Object.entries(FV_ATTRIBUTES)) {
    const bit = Number(v);
    if (bit === 0 || bit >= 0x001F0000 || bit === 2031616) continue;
    if (attr & bit) parts.push(name.replace('EFI_FVB2_', ''));
  }
  const align = (attr & mask) >>> 16;
  parts.push('ALIGN=' + (1 << align));
  if (attr & 0x80000000) parts.push('WEAK_ALIGNMENT');
  return parts.join(' | ');
}

/* ------------------------------------------------------------------ */
/* EFI_STATUS                                                          */
/* ------------------------------------------------------------------ */

const STATUS_NAMES = new Map();    // BigInt -> имя
if (hasGen(GEN_STATUS)) {
  for (const [code, name] of GEN_STATUS) STATUS_NAMES.set(BigInt(code), name);
}

const EFI = {
  SUCCESS: 0n,
  LOAD_ERROR: 0x8000000000000001n,
  INVALID_PARAMETER: 0x8000000000000002n,
  UNSUPPORTED: 0x8000000000000003n,
  BAD_BUFFER_SIZE: 0x8000000000000004n,
  BUFFER_TOO_SMALL: 0x8000000000000005n,
  NOT_READY: 0x8000000000000006n,
  DEVICE_ERROR: 0x8000000000000007n,
  WRITE_PROTECTED: 0x8000000000000008n,
  OUT_OF_RESOURCES: 0x8000000000000009n,
  VOLUME_CORRUPTED: 0x800000000000000an,
  VOLUME_FULL: 0x800000000000000bn,
  NO_MEDIA: 0x800000000000000cn,
  MEDIA_CHANGED: 0x800000000000000dn,
  NOT_FOUND: 0x800000000000000en,
  ACCESS_DENIED: 0x800000000000000fn,
  NO_RESPONSE: 0x8000000000000010n,
  NO_MAPPING: 0x8000000000000011n,
  TIMEOUT: 0x8000000000000012n,
  NOT_STARTED: 0x8000000000000013n,
  ALREADY_STARTED: 0x8000000000000014n,
  ABORTED: 0x8000000000000015n,
  SECURITY_VIOLATION: 0x800000000000001an,
  CRC_ERROR: 0x800000000000001bn,
  END_OF_MEDIA: 0x800000000000001cn,
  END_OF_FILE: 0x800000000000001fn,
  INVALID_LANGUAGE: 0x8000000000000020n,
  COMPROMISED_DATA: 0x8000000000000021n,
  WARN_UNKNOWN_GLYPH: 1n,
};

/** Имя кода состояния EFI_STATUS (принимает BigInt или number). */
function statusName(code) {
  let v;
  try { v = BigInt(code); } catch (e) { return 'EFISTATUS(' + code + ')'; }
  const m = STATUS_NAMES.get(v);
  if (m) return m;
  if (v & 0x8000000000000000n) return `EFI_ERROR(0x${(v & 0xffffffffn).toString(16).toUpperCase()})`;
  return `EFI_WARN_${v}`;
}

function isError(code) {
  try { return (BigInt(code) & 0x8000000000000000n) !== 0n; } catch (e) { return false; }
}

/* ------------------------------------------------------------------ */
/* Имена GUID, которых нет в .dec/Include (или названные неудобно)      */
/* ------------------------------------------------------------------ */

/* Файловая система FV: в generated-файле имена вида gEfiFirmwareFileSystem2Guid —
   оставляем как есть. Здесь только псевдонимы для подписей в UI. */
const GUID_PRETTY = new Map([
  ['8C8CE578-8A3D-4F1C-9935-896185C32DD3', 'FFS2 (EFI_FIRMWARE_FILE_SYSTEM2)'],
  ['5473C07A-3DCB-4DCA-BD6F-1E9689E7349A', 'FFS3 (EFI_FIRMWARE_FILE_SYSTEM3)'],
]);

function guidPretty(guid) {
  const g = String(guid).toUpperCase();
  return GUID_PRETTY.get(g) || guidLabel(g);
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    guidFromBytes, guidToBytes, guidFromHex, guidFromC, registerGuids,
    GUID_NAMES, guidName, guidLabel, guidShortName, guidPretty,
    FV_FILETYPE, SECTION_TYPE, DEPEX_OPCODE, HOB_TYPE, RESOURCE_TYPE,
    FV_ATTRIBUTES, PPI_DESCRIPTOR, BOOT_MODE, TPL, MEMORY_TYPE,
    ALLOCATE_TYPE, LOCATE_SEARCH_TYPE, fvAttributesString,
    STATUS_NAMES, STATUS: EFI, EFI, statusName, isError,
  };
}
