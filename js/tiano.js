/*
 * tiano.js — порт EFI/Tiano (PI_STD) декомпрессора из
 * MdePkg/Library/BaseUefiDecompressLib/BaseUefiDecompressLib.c (+Internals.h).
 *
 * Формат потока (данные EFI_SECTION_COMPRESSION после 9-байтного
 * EFI_COMPRESSION_SECTION, т.е. «Source» для UefiDecompress*):
 *   u32 CompSize; u32 OrigSize; bitstream...
 * Версии алгоритма (UefiTianoDecompress(Version)):
 *   1 — UEFI 2.0 / PI стандартный (mPBit = 4)  <-> BaseTools EfiCompress
 *   2 — Tiano (mPBit = 5)                      <-> BaseTools TianoCompress
 *
 * Порт посимвольно следует C-логике (32-битные переполнения через >>>0 /
 * |0, сравнения (INT16) через приведения), чтобы побитово совпадать с
 * эталонным декодером прошивки.
 */
/* eslint-disable no-cond-assign */
(function (global) {
  'use strict';

  /* --- BaseUefiDecompressLibInternals.h --- */
  const BITBUFSIZ = 32;
  const MAXMATCH = 256;
  const THRESHOLD = 3;
  const CODE_BIT = 16;
  const BAD_TABLE = 0xFFFF;          // (UINT16)(-1)

  const NC = 0xff + MAXMATCH + 2 - THRESHOLD;   // 510
  const CBIT = 9;
  const MAXPBIT = 5;
  const TBIT = 5;
  const MAXNP = (1 << MAXPBIT) - 1;             // 31
  const NT = CODE_BIT + 3;                      // 19
  const NPT = NT > MAXNP ? NT : MAXNP;          // 31

  const BIT8 = 0x100;                           // Base.h: BIT8 = 0x100 (Decode(): CharC-(BIT8-THRESHOLD))

  function shl32 (x, n) {                       // LShiftU64 + cast к UINT32
    return n >= 32 ? 0 : (x << n) >>> 0;
  }

  /* SCRATCH_DATA */
  function SdNew () {
    return {
      mSrcBase: null, mDstBase: null,
      mOutBuf: 0, mInBuf: 0,
      mBitCount: 0, mBitBuf: 0, mSubBitBuf: 0,
      mBlockSize: 0, mCompSize: 0, mOrigSize: 0,
      mBadTableFlag: 0,
      mLeft: new Uint16Array(2 * NC - 1),
      mRight: new Uint16Array(2 * NC - 1),
      mCLen: new Uint8Array(NC),
      mPTLen: new Uint8Array(NPT),
      mCTable: new Uint16Array(4096),
      mPTTable: new Uint16Array(256),
      mPBit: 4
    };
  }

  /* VOID FillBuf (Sd, NumOfBits) */
  function FillBuf (Sd, NumOfBits) {
    Sd.mBitBuf = shl32(Sd.mBitBuf, NumOfBits);
    while (NumOfBits > Sd.mBitCount) {
      NumOfBits = NumOfBits - Sd.mBitCount;
      Sd.mBitBuf |= shl32(Sd.mSubBitBuf, NumOfBits);
      if (Sd.mCompSize > 0) {
        Sd.mCompSize--;
        Sd.mSubBitBuf = Sd.mSrcBase[Sd.mInBuf++];
        Sd.mBitCount = 8;
      } else {
        Sd.mSubBitBuf = 0;
        Sd.mBitCount = 8;
      }
    }
    Sd.mBitCount = Sd.mBitCount - NumOfBits;
    Sd.mBitBuf |= Sd.mSubBitBuf >>> Sd.mBitCount;
    Sd.mBitBuf >>>= 0;
  }

  /* UINT32 GetBits (Sd, NumOfBits) */
  function GetBits (Sd, NumOfBits) {
    const OutBits = (NumOfBits === 0) ? 0 : (Sd.mBitBuf >>> (BITBUFSIZ - NumOfBits));
    FillBuf (Sd, NumOfBits);
    return OutBits;
  }

  /* UINT16 MakeTable (Sd, NumOfChar, BitLen, TableBits, Table) */
  function MakeTable (Sd, NumOfChar, BitLen, TableBits, Table) {
    const Count = new Uint16Array(17);
    const Weight = new Uint16Array(17);
    const Start = new Uint16Array(18);
    let Index3, Index, Len, Char, JuBits, Avail, NextCode, Mask;
    let WordOfStart, WordOfCount, MaxTableLength;

    for (Index = 0; Index <= 16; Index++) Count[Index] = 0;

    for (Index = 0; Index < NumOfChar; Index++) {
      if (BitLen[Index] > 16) return BAD_TABLE;
      Count[BitLen[Index]]++;
    }

    Start[0] = 0;
    Start[1] = 0;

    for (Index = 1; Index <= 16; Index++) {
      WordOfStart = Start[Index];
      WordOfCount = Count[Index];
      Start[Index + 1] = (WordOfStart + (WordOfCount << (16 - Index))) & 0xFFFF;
    }

    if (Start[17] !== 0) return BAD_TABLE;

    JuBits = 16 - TableBits;

    Weight[0] = 0;
    for (Index = 1; Index <= TableBits; Index++) {
      Start[Index] >>>= JuBits;
      Weight[Index] = (1 << (TableBits - Index)) & 0xFFFF;
    }
    while (Index <= 16) {
      Weight[Index] = (1 << (16 - Index)) & 0xFFFF;
      Index++;
    }

    Index = (Start[TableBits + 1] >>> JuBits) & 0xFFFF;

    if (Index !== 0) {
      Index3 = 1 << TableBits;
      if (Index < Index3) Table.fill(0, Index, Index3);
    }

    Avail = NumOfChar;
    Mask = (1 << (15 - TableBits)) & 0xFFFF;
    MaxTableLength = 1 << TableBits;

    for (Char = 0; Char < NumOfChar; Char++) {
      Len = BitLen[Char];
      if ((Len === 0) || (Len >= 17)) continue;

      NextCode = (Start[Len] + Weight[Len]) & 0xFFFF;

      if (Len <= TableBits) {
        if ((Start[Len] >= NextCode) || (NextCode > MaxTableLength)) return BAD_TABLE;
        for (Index = Start[Len]; Index < NextCode; Index++) Table[Index] = Char;
      } else {
        Index3 = Start[Len];
        let pArr = Table;
        let pIdx = Index3 >>> JuBits;
        Index = Len - TableBits;

        while (Index !== 0) {
          if ((pArr[pIdx] === 0) && (Avail < (2 * NC - 1))) {
            Sd.mRight[Avail] = 0;
            Sd.mLeft[Avail] = 0;
            pArr[pIdx] = Avail;
            Avail++;
          }
          const v = pArr[pIdx];
          if (v < (2 * NC - 1)) {
            pArr = ((Index3 & Mask) !== 0) ? Sd.mRight : Sd.mLeft;
            pIdx = v;
          }
          Index3 = (Index3 << 1) >>> 0;
          Index--;
        }
        pArr[pIdx] = Char;
      }
      Start[Len] = NextCode;
    }
    return 0;
  }

  /* UINT32 DecodeP (Sd) */
  function DecodeP (Sd) {
    let Val = Sd.mPTTable[Sd.mBitBuf >>> (BITBUFSIZ - 8)];
    let Mask, Pos;

    if (Val >= MAXNP) {
      Mask = 1 << (BITBUFSIZ - 1 - 8);
      do {
        if ((Sd.mBitBuf & Mask) !== 0) Val = Sd.mRight[Val];
        else Val = Sd.mLeft[Val];
        Mask >>>= 1;
      } while (Val >= MAXNP);
    }

    FillBuf(Sd, Sd.mPTLen[Val]);

    Pos = Val;
    if (Val > 1) {
      Pos = ((1 << (Val - 1)) + GetBits(Sd, Val - 1)) >>> 0;
    }
    return Pos;
  }

  /* UINT16 ReadPTLen (Sd, nn, nbit, Special) */
  function ReadPTLen (Sd, nn, nbit, Special) {
    let Number, CharC, Index, Mask;

    Number = GetBits(Sd, nbit) & 0xFFFF;

    if (Number === 0) {
      CharC = GetBits(Sd, nbit) & 0xFFFF;
      Sd.mPTTable.fill(CharC);
      Sd.mPTLen.fill(0, 0, nn);
      return 0;
    }

    Index = 0;
    while (Index < Number && Index < NPT) {
      CharC = (Sd.mBitBuf >>> (BITBUFSIZ - 3)) & 0xFFFF;
      if (CharC === 7) {
        Mask = 1 << (BITBUFSIZ - 1 - 3);
        while (Mask & Sd.mBitBuf) {
          Mask >>>= 1;
          CharC += 1;
        }
      }
      FillBuf(Sd, (CharC < 7) ? 3 : CharC - 3);
      Sd.mPTLen[Index++] = CharC;

      if (Index === Special) {
        CharC = GetBits(Sd, 2) & 0xFFFF;
        while ((--CharC << 16 >> 16) >= 0 && Index < NPT) {   // (INT16)(--CharC)
          Sd.mPTLen[Index++] = 0;
        }
      }
    }

    while (Index < nn && Index < NPT) Sd.mPTLen[Index++] = 0;

    return MakeTable(Sd, nn, Sd.mPTLen, 8, Sd.mPTTable);
  }

  /* VOID ReadCLen (Sd) */
  function ReadCLen (Sd) {
    let Number, CharC, Index, Mask;

    Number = GetBits(Sd, CBIT) & 0xFFFF;

    if (Number === 0) {
      CharC = GetBits(Sd, CBIT) & 0xFFFF;
      Sd.mCLen.fill(0, 0, NC);
      Sd.mCTable.fill(CharC);
      return;
    }

    Index = 0;
    while (Index < Number && Index < NC) {
      CharC = Sd.mPTTable[Sd.mBitBuf >>> (BITBUFSIZ - 8)];
      if (CharC >= NT) {
        Mask = 1 << (BITBUFSIZ - 1 - 8);
        do {
          if (Mask & Sd.mBitBuf) CharC = Sd.mRight[CharC];
          else CharC = Sd.mLeft[CharC];
          Mask >>>= 1;
        } while (CharC >= NT);
      }

      FillBuf(Sd, Sd.mPTLen[CharC]);

      if (CharC <= 2) {
        if (CharC === 0) {
          CharC = 1;
        } else if (CharC === 1) {
          CharC = (GetBits(Sd, 4) + 3) & 0xFFFF;
        } else if (CharC === 2) {
          CharC = (GetBits(Sd, CBIT) + 20) & 0xFFFF;
        }
        while ((--CharC << 16 >> 16) >= 0 && Index < NC) {    // (INT16)(--CharC)
          Sd.mCLen[Index++] = 0;
        }
      } else {
        Sd.mCLen[Index++] = CharC - 2;
      }
    }

    Sd.mCLen.fill(0, Index, NC);

    MakeTable(Sd, NC, Sd.mCLen, 12, Sd.mCTable);
  }

  /* UINT16 DecodeC (Sd) */
  function DecodeC (Sd) {
    let Index2, Mask;

    if (Sd.mBlockSize === 0) {
      Sd.mBlockSize = GetBits(Sd, 16) & 0xFFFF;

      Sd.mBadTableFlag = ReadPTLen(Sd, NT, TBIT, 3);
      if (Sd.mBadTableFlag !== 0) return 0;

      ReadCLen(Sd);

      Sd.mBadTableFlag = ReadPTLen(Sd, MAXNP, Sd.mPBit, 0xFFFF);   // (UINT16)(-1)
      if (Sd.mBadTableFlag !== 0) return 0;
    }

    Sd.mBlockSize--;
    Index2 = Sd.mCTable[Sd.mBitBuf >>> (BITBUFSIZ - 12)];

    if (Index2 >= NC) {
      Mask = 1 << (BITBUFSIZ - 1 - 12);
      do {
        if ((Sd.mBitBuf & Mask) !== 0) Index2 = Sd.mRight[Index2];
        else Index2 = Sd.mLeft[Index2];
        Mask >>>= 1;
      } while (Index2 >= NC);
    }

    FillBuf(Sd, Sd.mCLen[Index2]);
    return Index2;
  }

  /* VOID Decode (Sd) */
  function Decode (Sd) {
    let BytesRemain, DataIdx, CharC;

    BytesRemain = 0xFFFF;      // (UINT16)(-1)
    DataIdx = 0;

    for (;;) {
      CharC = DecodeC(Sd);
      if (Sd.mBadTableFlag !== 0) return;

      if (CharC < 256) {
        if (Sd.mOutBuf >= Sd.mOrigSize) return;
        Sd.mDstBase[Sd.mOutBuf++] = CharC;
      } else {
        CharC = (CharC - (BIT8 - THRESHOLD)) & 0xFFFF;   // длинна совпадения
        BytesRemain = CharC;
        DataIdx = (Sd.mOutBuf - DecodeP(Sd) - 1) >>> 0;

        BytesRemain--;
        while ((BytesRemain << 16 >> 16) >= 0) {          // (INT16)
          if (Sd.mOutBuf >= Sd.mOrigSize) return;
          if (DataIdx >= Sd.mOrigSize) {
            Sd.mBadTableFlag = BAD_TABLE;
            return;
          }
          Sd.mDstBase[Sd.mOutBuf++] = Sd.mDstBase[DataIdx++];
          BytesRemain--;
        }
        if (Sd.mOutBuf >= Sd.mOrigSize) return;
      }
    }
  }

  /* UINT32 CompSize, OrigSize из 8-байтного заголовка; проверка как в
   * UefiDecompressGetInfo. Бросает Error при некорректном источнике. */
  function tianoGetInfo (src, off, size) {
    if (off === undefined) off = 0;
    if (size === undefined) size = src.length - off;
    if (size < 8) throw new Error('TIANO: source too short');
    const compSize = (src[off] | (src[off + 1] << 8) | (src[off + 2] << 16) | (src[off + 3] << 24)) >>> 0;
    const origSize = (src[off + 4] | (src[off + 5] << 8) | (src[off + 6] << 16) | (src[off + 7] << 24)) >>> 0;
    if ((size < (compSize + 8)) || ((compSize + 8) < 8)) {
      throw new Error('TIANO: bad compressed size');
    }
    return { compSize: compSize, origSize: origSize };
  }

  /* RETURN_STATUS UefiTianoDecompress(Source, Destination, Scratch, Version)
   * src — Uint8Array c 8-байтным заголовком; возвращает Uint8Array(OrigSize).
   * version: 1 = UEFI/PI std (mPBit=4), 2 = Tiano (mPBit=5). */
  function tianoDecompress (src, off, size, version) {
    if (off === undefined) off = 0;
    if (size === undefined) size = src.length - off;
    if (version === undefined) version = 1;
    const info = tianoGetInfo(src, off, size);

    const Sd = SdNew();
    Sd.mSrcBase = src;
    Sd.mInBuf = off + 8;
    Sd.mCompSize = info.compSize;
    Sd.mOrigSize = info.origSize;
    Sd.mDstBase = new Uint8Array(info.origSize);
    if (version === 1) Sd.mPBit = 4;
    else Sd.mPBit = 5;

    if (Sd.mOrigSize === 0) return Sd.mDstBase;   // C: сразу RETURN_SUCCESS

    FillBuf(Sd, BITBUFSIZ);
    Decode(Sd);

    if (Sd.mBadTableFlag !== 0) {
      throw new Error('TIANO: bad table (corrupted source)');
    }
    return Sd.mDstBase;
  }

  /* Обёртка в стиле UefiDecompress(): версия 1 (PI standard). */
  function uefiDecompress (src, off, size) {
    return tianoDecompress(src, off, size, 1);
  }

  const Tiano = {
    getInfo: tianoGetInfo,
    decompress: tianoDecompress,
    uefiDecompress: uefiDecompress,
    NC: NC, NPT: NPT, NT: NT, MAXNP: MAXNP, BAD_TABLE: BAD_TABLE
  };

  global.Tiano = Tiano;
  if (typeof module !== 'undefined' && module.exports) module.exports = Tiano;
})(typeof window !== 'undefined' ? window : globalThis);
