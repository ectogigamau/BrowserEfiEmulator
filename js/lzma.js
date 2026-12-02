/* js/lzma.js
 * Декомпрессия секций прошивки edk2:
 *   • LZMA   (GUID EE4E5898-3914-4259-9D6E-DC7BD79403CF) — заголовок 13 байт;
 *   • LZMA + BCJ x86 (GUID D42AE6BD-1352-4BFB-909A-CA72A6EAE889, «F86»);
 *   • декодер Tiano/PI_STD вынесен в js/tiano.js.
 *
 * Порт 1-в-1 с эталоном из дерева edk2:
 *   MdeModulePkg/Library/LzmaCustomDecompressLib/Sdk/C/LzmaDec.c
 *   MdeModulePkg/Library/LzmaCustomDecompressLib/Sdk/C/Bra86.c
 *   MdeModulePkg/Library/LzmaCustomDecompressLib/LzmaDecompress.c
 *
 * range/code < 2^32 — храним обычными числами и нормализуем через >>>0.
 */
'use strict';

/* ---------------------------- константы --------------------------------- */
const LZMA_PROPS_SIZE  = 5;
const LZMA_HDR_SIZE    = 13;               // props(5) + UINT64 uncompressed size
const LZMA_DIC_MIN     = 1 << 12;
const LZMA_PROB_TOTAL  = 2048;             // kBitModelTotal
const LZMA_TOP_VALUE   = 1 << 24;          // kTopValue
const LZMA_MOVE_BITS   = 5;

/* Абсолютные индексы в массиве probs (база probs_1664 = 1664, LzmaDec.c:122-145).
 * Относительные: SpecPos=-1664, IsRep0Long=-1536, RepLenCoder=-1280,
 * LenCoder=-768, IsMatch=-256, Align=0, IsRep=16, IsRepG0=28, IsRepG1=40,
 * IsRepG2=52, PosSlot=64, Literal=320; NUM_BASE_PROBS=1984. */
const _P_ALIGN      = 1664;
const _P_IS_REP     = 1680;
const _P_IS_REP_G0  = 1692;
const _P_IS_REP_G1  = 1704;
const _P_IS_REP_G2  = 1716;
const _P_POS_SLOT   = 1728;
const _P_LITERAL    = 1984;
const _P_NUM_BASE   = 1984;
const _P_IS_MATCH   = 1408;   // -256
const _P_REP_LEN    = 384;    // -1280
const _P_LEN_CODER  = 896;    // -768
const _P_SPEC_POS   = 0;      // 1664 + (-1664)
const _P_IS_REP0_LN = 128;    // 1664 + (-1536)

/* Внутри блока len-декодера (RepLenCoder/LenCoder), LzmaDec.c:91-96:
 * LenLow=0; LenHigh=2*(16<<3)=256; kNumLenProbs=256+256=512;
 * LenChoice=0; LenChoice2=8. */
const _LEN_HIGH    = 256;
const _LEN_CHOICE2 = 8;
const _K_LEN_NUM_PROBS = 512;

const _K_NUM_STATES      = 12;
const _K_NUM_LIT_STATES  = 7;
const _K_MATCH_MIN_LEN   = 2;
const _K_START_POS_MODEL = 4;
const _K_END_POS_MODEL   = 14;
const _K_NUM_ALIGN_BITS  = 4;
const _K_POS_SLOT_BITS   = 6;
const _K_NUM_LEN_TO_PS   = 4;
const _K_MATCH_SPEC_LEN  = 270;   // kMatchMinLen + 8*2 + 256

/* ----------------------- поток range-декодера --------------------------- */
/* Состояние range-декодера инкапсулировано в замыкании: read/normalize —
 * единственные места, читающие входной поток. */
function _makeRangeDecoder(src, off, end) {
  let buf = off;
  const srcEnd = (end === undefined ? src.length : end);
  let range = 0xFFFFFFFF;
  // RC_INIT_SIZE=5: первый байт обязан быть 0x00, code — следующие 4 BE.
  if (src[buf] !== 0) throw new Error('LZMA: bad range coder start byte');
  buf += 1;
  let code = (((src[buf] << 24) | (src[buf + 1] << 16) |
               (src[buf + 2] << 8) | src[buf + 3]) >>> 0);
  buf += 4;

  const N = function () {                       // NORMALIZE
    if (range < LZMA_TOP_VALUE) {
      range = (range * 256) >>> 0;
      // C читает *buf++ без проверки bufLimit: «предчтение» за конец
      // полезной данных берёт то, что лежит в памяти следом. Мы читаем те
      // же байты массива, а на границу потока реагирует условие цикла.
      const b = buf < src.length ? src[buf++] : 0;
      code = ((code * 256 + b) >>> 0);
    }
  };
  const st = {
    get range() { return range; }, set range(v) { range = v >>> 0; },
    get code()  { return code;  }, set code(v)  { code = v >>> 0;  },
    get buf()   { return buf; },
    normalize: N,
    /* Возвращает bound; вызывающий сравнивает code < bound. */
    bound: function (probVal) {
      N();
      return (((range >>> 11) * probVal) >>> 0);
    }
  };
  return st;
}

/* --------------------------- ядро декодера ------------------------------ */
/* props: Uint8Array[5] (LZMA_PROPS_SIZE); src — поток после 13-байтного
 * заголовка; outLen — точный размер распакованных данных. */
function lzmaDecodeAlone(props, src, srcOff, outLen, srcEnd) {
  const d0 = props[0];
  if (d0 >= 9 * 5 * 5) throw new Error('LZMA: unsupported props byte ' + d0);
  let dicSize = (props[1] | (props[2] << 8) | (props[3] << 16) | (props[4] << 24)) >>> 0;
  if (dicSize < LZMA_DIC_MIN) dicSize = LZMA_DIC_MIN;
  const lc = d0 % 9;
  const d1 = Math.floor(d0 / 9);
  const pb = Math.floor(d1 / 5);
  const lp = d1 % 5;
  if (lc + lp > 4) throw new Error('LZMA: lc+lp too big');

  const probs = new Uint16Array(_P_NUM_BASE + (0x300 << (lc + lp))).fill(1024);
  const out = new Uint8Array(outLen);
  const rc = _makeRangeDecoder(src, srcOff, srcEnd);
  const rcEnd = (srcEnd === undefined ? src.length : srcEnd);

  const pbMask = (1 << pb) - 1;
  const lpMask = (((0x100 << lp) >>> 0) - (0x100 >> lc)) >>> 0;
  const dicBufSize = outLen;

  // LzmaDec.c:889-890: reps инициализируются ЕДИНИЦЕЙ, state = 0.
  let state = 0, rep0 = 1, rep1 = 1, rep2 = 1, rep3 = 1;
  let dicPos = 0, processedPos = 0;
  let checkDicSize = 0;   // при one-shot (outLen <= dicSize) остаётся 0
  let len = 0;
  let finished = false;

  for (;;) {
    let posState = (processedPos & pbMask) << 4;
    let probIdx, ttt, bound;

    probIdx = _P_IS_MATCH + posState + state;
    ttt = probs[probIdx];
    bound = rc.bound(ttt);
    if (rc.code < bound) {
      /* ---------- ЛИТЕРАЛ ---------- */
      probs[probIdx] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
      rc.range = bound;
      let lit = _P_LITERAL;
      if (processedPos !== 0 || checkDicSize !== 0) {
        const prev = out[(dicPos === 0 ? dicBufSize : dicPos) - 1];
        lit += 3 * (((((processedPos << 8) + prev) & lpMask)) << lc);
      }
      processedPos++;
      let symbol = 1;
      if (state < _K_NUM_LIT_STATES) {
        state -= (state < 4) ? state : 3;
        do {
          const pI = lit + symbol;
          ttt = probs[pI];
          bound = rc.bound(ttt);
          if (rc.code < bound) {
            probs[pI] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
            rc.range = bound;
            symbol = symbol + symbol;
          } else {
            probs[pI] = ttt - (ttt >> LZMA_MOVE_BITS);
            rc.range = (rc.range - bound) >>> 0;
            rc.code = (rc.code - bound) >>> 0;
            symbol = symbol + symbol + 1;
          }
        } while (symbol < 0x100);
      } else {
        let matchByte = out[dicPos - rep0 + (dicPos < rep0 ? dicBufSize : 0)];
        let offs = 0x100;
        state -= (state < 10) ? 3 : 6;
        do {
          let bit;
          matchByte += matchByte;
          bit = offs;
          offs &= matchByte;
          const pI = lit + offs + bit + symbol;
          ttt = probs[pI];
          bound = rc.bound(ttt);
          if (rc.code < bound) {
            probs[pI] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
            rc.range = bound;
            symbol = symbol + symbol;
            offs ^= bit;
          } else {
            probs[pI] = ttt - (ttt >> LZMA_MOVE_BITS);
            rc.range = (rc.range - bound) >>> 0;
            rc.code = (rc.code - bound) >>> 0;
            symbol = symbol + symbol + 1;
          }
        } while (symbol < 0x100);
      }
      out[dicPos++] = symbol;
    } else {
      /* ---------- СОВПАДЕНИЕ ---------- */
      probs[probIdx] = ttt - (ttt >> LZMA_MOVE_BITS);
      rc.range = (rc.range - bound) >>> 0;
      rc.code = (rc.code - bound) >>> 0;

      probIdx = _P_IS_REP + state;
      ttt = probs[probIdx];
      bound = rc.bound(ttt);
      let coderBase;
      if (rc.code < bound) {                       // новый match, обнуление rep
        probs[probIdx] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
        rc.range = bound;
        state += _K_NUM_STATES;
        coderBase = _P_LEN_CODER;
      } else {
        probs[probIdx] = ttt - (ttt >> LZMA_MOVE_BITS);
        rc.range = (rc.range - bound) >>> 0;
        rc.code = (rc.code - bound) >>> 0;

        let distance;
        probIdx = _P_IS_REP_G0 + state;
        ttt = probs[probIdx];
        bound = rc.bound(ttt);
        if (rc.code < bound) {
          probs[probIdx] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
          rc.range = bound;
          probIdx = _P_IS_REP0_LN + posState + state;
          ttt = probs[probIdx];
          bound = rc.bound(ttt);
          if (rc.code < bound) {                   // rep0, длина 1
            probs[probIdx] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
            rc.range = bound;
            out[dicPos] = out[dicPos - rep0 + (dicPos < rep0 ? dicBufSize : 0)];
            dicPos++; processedPos++;
            state = state < _K_NUM_LIT_STATES ? 9 : 11;
            if (dicPos >= outLen) { finished = true; break; }
            if (rc.buf >= rcEnd) {
              throw new Error('LZMA: input exhausted (1)');
            }
            continue;
          }
          probs[probIdx] = ttt - (ttt >> LZMA_MOVE_BITS);
          rc.range = (rc.range - bound) >>> 0;
          rc.code = (rc.code - bound) >>> 0;
        } else {
          probs[probIdx] = ttt - (ttt >> LZMA_MOVE_BITS);
          rc.range = (rc.range - bound) >>> 0;
          rc.code = (rc.code - bound) >>> 0;
          probIdx = _P_IS_REP_G1 + state;
          ttt = probs[probIdx];
          bound = rc.bound(ttt);
          if (rc.code < bound) {
            probs[probIdx] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
            rc.range = bound;
            distance = rep1;
          } else {
            probs[probIdx] = ttt - (ttt >> LZMA_MOVE_BITS);
            rc.range = (rc.range - bound) >>> 0;
            rc.code = (rc.code - bound) >>> 0;
            probIdx = _P_IS_REP_G2 + state;
            ttt = probs[probIdx];
            bound = rc.bound(ttt);
            if (rc.code < bound) {
              probs[probIdx] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
              rc.range = bound;
              distance = rep2;
            } else {
              probs[probIdx] = ttt - (ttt >> LZMA_MOVE_BITS);
              rc.range = (rc.range - bound) >>> 0;
              rc.code = (rc.code - bound) >>> 0;
              distance = rep3;
              rep3 = rep2;
            }
            rep2 = rep1;
          }
          rep1 = rep0;
          rep0 = distance;
        }
        state = state < _K_NUM_LIT_STATES ? 8 : 11;
        coderBase = _P_REP_LEN;
      }

      /* ----- декодирование len (дерево LenChoice/LenLow/LenHigh) ----- */
      {
        let offset, lim;
        let pLen = coderBase;                      // LenChoice = base+0
        ttt = probs[pLen];
        bound = rc.bound(ttt);
        if (rc.code < bound) {
          probs[pLen] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
          rc.range = bound;
          pLen = coderBase + posState;             // LenLow + GET_LEN_STATE
          offset = 0; lim = 8;
        } else {
          probs[pLen] = ttt - (ttt >> LZMA_MOVE_BITS);
          rc.range = (rc.range - bound) >>> 0;
          rc.code = (rc.code - bound) >>> 0;
          pLen = coderBase + _LEN_CHOICE2;
          ttt = probs[pLen];
          bound = rc.bound(ttt);
          if (rc.code < bound) {
            probs[pLen] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
            rc.range = bound;
            pLen = coderBase + posState + 8;
            offset = 8; lim = 8;
          } else {
            probs[pLen] = ttt - (ttt >> LZMA_MOVE_BITS);
            rc.range = (rc.range - bound) >>> 0;
            rc.code = (rc.code - bound) >>> 0;
            pLen = coderBase + _LEN_HIGH;
            offset = 16; lim = 256;
          }
        }
        len = 1;
        do {
          const pI = pLen + len;
          ttt = probs[pI];
          bound = rc.bound(ttt);
          if (rc.code < bound) {
            probs[pI] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
            rc.range = bound;
            len = len + len;
          } else {
            probs[pI] = ttt - (ttt >> LZMA_MOVE_BITS);
            rc.range = (rc.range - bound) >>> 0;
            rc.code = (rc.code - bound) >>> 0;
            len = len + len + 1;
          }
        } while (len < lim);
        len -= lim;
        len += offset;
      }

      /* ----- расстояние (только для нового, не-rep, match) ----- */
      if (state >= _K_NUM_STATES) {
        const psIdx = _P_POS_SLOT +
          ((len < _K_NUM_LEN_TO_PS ? len : _K_NUM_LEN_TO_PS - 1) << _K_POS_SLOT_BITS);
        let distance = 1;                          // TREE_6_DECODE
        do {
          const pI = psIdx + distance;
          ttt = probs[pI];
          bound = rc.bound(ttt);
          if (rc.code < bound) {
            probs[pI] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
            rc.range = bound;
            distance = distance + distance;
          } else {
            probs[pI] = ttt - (ttt >> LZMA_MOVE_BITS);
            rc.range = (rc.range - bound) >>> 0;
            rc.code = (rc.code - bound) >>> 0;
            distance = distance + distance + 1;
          }
        } while (distance < (1 << 6));
        distance -= (1 << 6);

        if (distance >= _K_START_POS_MODEL) {
          const posSlot = distance;
          let numDirectBits = ((distance >> 1) - 1);
          distance = (2 | (distance & 1));
          if (posSlot < _K_END_POS_MODEL) {
            distance <<= numDirectBits;              // LzmaDec.c:438 (SDK 22.x)
            let pSpec = _P_SPEC_POS;                 // REV_BIT читает p[distance]
            let m = 1;
            distance++;
            do {                                   // REV_BIT_VAR
              const pI = pSpec + distance;
              ttt = probs[pI];
              bound = rc.bound(ttt);
              if (rc.code < bound) {
                probs[pI] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
                rc.range = bound;
                distance += m; m += m;
              } else {
                probs[pI] = ttt - (ttt >> LZMA_MOVE_BITS);
                rc.range = (rc.range - bound) >>> 0;
                rc.code = (rc.code - bound) >>> 0;
                m += m; distance += m;
              }
            } while (--numDirectBits);
            distance -= m;
          } else {
            numDirectBits -= _K_NUM_ALIGN_BITS;
            do {                                   // прямые биты без модели
              rc.normalize();
              rc.range = (rc.range >>> 1);
              const r = rc.range;
              let c = (rc.code - r) >>> 0;
              const t = ((0 - (c >>> 31)) >>> 0);  // 0xFFFFFFFF при занятом бите
              distance = ((distance << 1) + ((t + 1) >>> 0)) >>> 0;
              rc.code = (c + (r & t)) >>> 0;
            } while (--numDirectBits);
            let pAl = _P_ALIGN;
            distance <<= _K_NUM_ALIGN_BITS;
            {
              let i = 1;                           // REV_BIT_CONST ×3 + LAST
              for (let k = 0; k < 3; k++) {
                const mm = 1 << k;
                const pI = pAl + i;
                ttt = probs[pI];
                bound = rc.bound(ttt);
                if (rc.code < bound) {
                  probs[pI] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
                  rc.range = bound;
                  i += mm;
                } else {
                  probs[pI] = ttt - (ttt >> LZMA_MOVE_BITS);
                  rc.range = (rc.range - bound) >>> 0;
                  rc.code = (rc.code - bound) >>> 0;
                  i += mm * 2;
                }
              }
              const pI = pAl + i;                  // REV_BIT_LAST m=8
              ttt = probs[pI];
              bound = rc.bound(ttt);
              if (rc.code < bound) {
                probs[pI] = ttt + ((LZMA_PROB_TOTAL - ttt) >> LZMA_MOVE_BITS);
                rc.range = bound;
                i -= 8;
              } else {
                probs[pI] = ttt - (ttt >> LZMA_MOVE_BITS);
                rc.range = (rc.range - bound) >>> 0;
                rc.code = (rc.code - bound) >>> 0;
              }
              distance |= i;
            }
            if (distance === 0xFFFFFFFF) {         // маркер конца потока
              len = _K_MATCH_SPEC_LEN;
              state -= _K_NUM_STATES;
              finished = true;
              break;
            }
          }
        }
        rep3 = rep2; rep2 = rep1; rep1 = rep0;
        rep0 = distance + 1;
        state = (state < _K_NUM_STATES + _K_NUM_LIT_STATES)
          ? _K_NUM_LIT_STATES : _K_NUM_LIT_STATES + 3;
        if (distance >= (checkDicSize === 0 ? processedPos : checkDicSize)) {
          throw new Error('LZMA: distance out of window (dist=0x' + distance.toString(16) +
            ' proc=' + processedPos + ' dicPos=' + dicPos + ' len=' + len + ' state=' + state + ')');
        }
      }

      len += _K_MATCH_MIN_LEN;

      /* ----- копирование совпадения ----- */
      {
        const rem = outLen - dicPos;
        if (rem <= 0) throw new Error('LZMA: output overflow before end');
        const curLen = rem < len ? rem : len;
        const pos = dicPos - rep0 + (dicPos < rep0 ? dicBufSize : 0);
        processedPos += curLen;
        len -= curLen;
        if (curLen > dicBufSize - pos) {
          throw new Error('LZMA: dictionary wrap not supported');
        }
        for (let i = 0; i < curLen; i++) out[dicPos + i] = out[pos + i];
        dicPos += curLen;
      }
    }
    if (dicPos >= outLen) break;
    // Условие выхода C: while (dicPos < limit && buf < bufLimit)
    if (rc.buf >= rcEnd) {
      throw new Error('LZMA: input exhausted before end of output');
    }
  }

  if (!finished && dicPos !== outLen) {
    throw new Error('LZMA: unexpected end of stream (' + dicPos + '/' + outLen + ')');
  }
  return out.subarray(0, outLen);
}

/* ------------------------- фильтр BCJ x86 ------------------------------- */
/* Порт x86_Convert() из Bra86.c (строки 10-91). Модифицирует data на месте;
 * state — входное/выходное состояние (mask, 3 бита). Возвращает число
 * обработанных байт. Для декодирования encoding = 0. */
function _test86MSByte(b) { return (((b + 1) & 0xFE) === 0); }

function x86Convert(data, size, ip, state) {
  let pos = 0;
  let mask = state & 7;
  if (size < 5) return { pos: 0, state: mask };
  size -= 4;
  ip = (ip + 5) >>> 0;

  for (;;) {
    let p = pos;                     // индекс «E8/0F 80» кандидата
    const limit = size;
    while (p < limit) { if ((data[p] & 0xFE) === 0xE8) break; p++; }
    const d = p - pos;
    pos = p;
    if (p >= limit) {
      return { pos: pos, state: (d > 2 ? 0 : (mask >>> d)) };
    }
    if (d > 2) {
      mask = 0;
    } else {
      mask >>>= d;
      if (mask !== 0 && (mask > 4 || mask === 3 ||
          _test86MSByte(data[p + ((mask >>> 1) + 1)]))) {
        mask = ((mask >>> 1) | 4);
        pos++;
        continue;
      }
    }

    if (_test86MSByte(data[p + 4])) {
      let v = (((data[p + 4] << 24) | (data[p + 3] << 16) |
                (data[p + 2] << 8) | data[p + 1]) >>> 0);
      const cur = (ip + pos) >>> 0;
      pos += 5;
      v = (v - cur) >>> 0;                          // decoding
      if (mask !== 0) {
        const sh = ((mask & 6) << 2);
        if (_test86MSByte((v >>> sh) & 0xFF)) {
          v = (v ^ ((((0x100 << sh) - 1) >>> 0))) >>> 0;
          v = (v - cur) >>> 0;
        }
        mask = 0;
      }
      data[p + 1] = v & 0xFF;
      data[p + 2] = (v >>> 8) & 0xFF;
      data[p + 3] = (v >>> 16) & 0xFF;
      data[p + 4] = ((v & 0x1000000) !== 0) ? 0xFF : 0x00;  // (Byte)(0-((v>>24)&1))
    } else {
      mask = ((mask >>> 1) | 4);
      pos++;
    }
  }
}

/* ------------------------- публичный API -------------------------------- */
function _readU64LE(b, off) {
  let v = 0;
  for (let i = 7; i >= 0; i--) v = v * 256 + b[off + i];
  return v;
}

/* Размер распакованных данных из 13-байтного заголовка EDK2 LZMA. */
function lzmaGetUncompressedSize(data, off) {
  return _readU64LE(data, off + 5);
}

/* data[off..off+size) — содержимое секции GUID_DEFINED (LZMA, EE4E5898):
 * 13-байтный заголовок + LZMA-поток. Возвращает Uint8Array. */
function lzmaDecompressBuffer(data, off, size) {
  if (size < LZMA_HDR_SIZE) throw new Error('LZMA: section too small');
  const outLen = lzmaGetUncompressedSize(data, off);
  if (outLen > 0xFFFFFFFF) throw new Error('LZMA: output too big');
  return lzmaDecodeAlone(data.subarray(off, off + LZMA_PROPS_SIZE),
                         data, off + LZMA_HDR_SIZE, outLen, off + size);
}

/* LZMA + BCJ x86 («F86», D42AE6BD): сначала LZMA, затем x86_Convert. */
function lzmaF86DecompressBuffer(data, off, size) {
  const out = lzmaDecompressBuffer(data, off, size);
  x86Convert(out, out.length, 0, 0);
  return out;
}

/* ------------------------- экспорт (namespace) --------------------------- */
/* Классический <script>: const видны всем скриптам страницы; дополнительно
 * вешаем единый namespace Lzma (для fv.js и для Node-тестов). */
const Lzma = {
  decode: lzmaDecodeAlone,
  decompressGuided: lzmaDecompressBuffer,
  decompressGuidedF86: lzmaF86DecompressBuffer,
  getUncompressedSize: lzmaGetUncompressedSize,
  x86Convert: x86Convert,
  LZMA_PROPS_SIZE: LZMA_PROPS_SIZE,
  LZMA_HDR_SIZE: LZMA_HDR_SIZE
};
if (typeof window !== 'undefined') window.Lzma = Lzma;
if (typeof globalThis !== 'undefined') globalThis.Lzma = Lzma;
if (typeof module !== 'undefined' && module.exports) module.exports = Lzma;
