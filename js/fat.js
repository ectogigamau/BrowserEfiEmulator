/* js/fat.js — виртуальный FAT32-носитель host-диска.
 *
 * Образ целиком: MBR (LBA0) + один раздел типа 0x0C (FAT32/LFN) с LBA 2048,
 * том = остаток диска. Тот же образ подаётся:
 *   • OVMF     — через virtio-blk (js/virtio.js; в FD есть VirtioPciDeviceDxe+VirtioBlkDxe);
 *   • RECOVERY — через EMU_BLOCK_IO_PROTOCOL (pei.js buildBlockIoDevice).
 * Гость (PartitionDxe + FatPkg EnhancedFatDxe из FD) монтирует раздел сам;
 * хост работает с файлами напрямую по образу (insertFile/readFile/removeFile,
 * пути через '/' — 'Docs/Notes.txt'; каталоги создаются автоматически при
 * вставке и явно mkdir(); точечные записи '.'/'..' не пишутся — FatPkg
 * разрешает '..' по дереву открытых каталогов, а корень без точек работал
 * всегда).
 * Своих кэшей нет: FAT/корень/FSInfo парсятся при каждой операции, поэтому
 * записи гостя видны хосту немедленно (общий буфер this.bytes).
 *
 * Геометрия/формат выверены по коду EDK2:
 *   PartitionDxe Mbr.c PartitionValidMbr — подпись 0x55AA, хотя бы один раздел
 *     с OSIndicator!=0 и Size!=0, без перекрытий, EndLBA <= LastLba. CHS и
 *     флаг активности не проверяются.
 *   FatPkg Init.c FatOpenDevice — FAT32 по FATSz16==0 && FATSz32!=0;
 *     RsvdSecCnt/NumFats/Sectors != 0; MaxCluster >= FAT_MAX_FAT16_CLUSTER
 *     (0xFFF5) — иначе тип не подтвердится.
 *   FatPkg FatFileSystem.h — FAT_INFO_SECTOR: Sig 0x41615252 @0x000,
 *     InfoBegin 0x61417272 @0x1E0, ClusterCount @0x1E4, NextCluster @0x1E8,
 *     InfoEnd 0xAA550000 @0x1F8 (на 4 байта раньше MS-образца — пишем как EDK2);
 *     конец цепи FAT32: entry >= 0x0FFFFFF7 (FileSpace.c:119), пишем 0x0FFFFFFF.
 *   FAT[1] = 0x0FFFFFFF — чистый том (гостевой dirty-бит: bit 27, Flush.c).
 *
 *   FatPkg DirectoryManage.c FatLoadLongNameEntry — LFN принимается гостем
 *     только если Attributes==0x0F, Type==0, MustBeZero(offset 26)==0,
 *     Checksum==FatCheckSum(8.3-имени) и ordinal 1..N|0x40 идут перед короткой
 *     записью в обратном порядке; иначе гость показывает только 8.3-имя.
 *   FatPkg FileName.c FatCheckSum — чексумма это rotate-right на 1 плюс байт.
 *
 * Имена: если имя без потерь ложится в 8.3, пишем одну короткую запись, а регистр
 * передаём CaseFlag'ом (0x08 — имя в нижнем, 0x10 — расширение; FatSetCaseFlag).
 * Смешанный регистр, слишком длинная база/расширение или недопустимые символы —
 * LFN (UTF-16 + 0x0000 + 0xFFFF до кратного 13 символам) с генерированным
 * коротким именем вида NAME~N. При нехватке места образ удваивается
 * с переносом файлов (гостевые изменения метаданных при росте теряются —
 * гостю нужен Reset; UI это отражает).
 */
(function (global) {
  'use strict';

  const SS = 512;                 // сектор
  const PART_LBA = 2048;          // начало раздела (выравнивание 1 MiB)
  const RS = 32;                  // зарезервированных секторов тома (FSInfo@1, backup@6/7)
  const NUM_FATS = 2;
  const SPECIAL = 0x0FFFFFF7;     // >= — резерв/конец цепи (EDK2 FAT_CLUSTER_SPECIAL_FAT32)
  const EOC = 0x0FFFFFFF;
  const A_RO = 0x01, A_VOL = 0x08, A_DIR = 0x10, A_ARC = 0x20, A_LFN = 0x0F;
  const LFN_MAX = 255;
  const MIN_SIZE = 40 << 20;      // ниже — кластеров уже меньше 0xFFF5, FAT32 невалидна
  const VOL_LABEL = 'EMULATOR   ';

  function dosTime(d) {
    return ((d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1)) & 0xffff;
  }
  function dosDate(d) {
    const y = Math.max(1980, Math.min(2107, d.getFullYear()));
    return (((y - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate()) & 0xffff;
  }
  function cleanName(name) {
    return String(name).replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').slice(0, LFN_MAX);
  }
  // сегмент пути: как cleanName, но '/' допустим как разделитель (сплит до вызова)
  function cleanSeg(s) {
    return String(s).replace(/[\\:*?"<>|\x00-\x1f]/g, '_').replace(/\.+$/, '').slice(0, LFN_MAX);
  }
  // 8.3-канонизация: {base<=8, ext<=3} в верхнем регистре, недопустимые символы — '_'
  function sanitize83(name) {
    const s = cleanName(name);
    const dot = s.lastIndexOf('.');
    let base = dot < 0 ? s : s.slice(0, dot);
    let ext = dot < 0 ? '' : s.slice(dot + 1);
    const fix = (x) => x.toUpperCase().replace(/[^A-Z0-9!#$%&'()\-@^_`{}~]/g, '_');
    base = fix(base || '_'); ext = fix(ext);
    return { base: base.slice(0, 8), ext: ext.slice(0, 3) };
  }
  /* чексумма LFN — побайтово как FatCheckSum (FatPkg/EnhancedFatDxe/FileName.c):
   * Sum = (Sum&1 ? 0x80 : 0) + (Sum >> 1) + byte, т.е. rotate-right на 1 плюс байт.
   * Ошибка здесь стоит гостю всех LFN: FatLoadLongNameEntry сверяет чексумму с
   * 8.3-именем и при несовпадении показывает только короткое имя. */
  function lfnChecksum(name11 /* Uint8Array view */) {
    let s = 0;
    for (let i = 0; i < 11; i++) s = (((s & 1) ? 0x80 : 0) + (s >> 1) + name11[i]) & 0xff;
    return s;
  }
  // CaseFlag короткой записи (FatFileSystem.h): 0x08 — имя в нижнем регистре,
  // 0x10 — расширение в нижнем; смешанный регистр выразить нельзя -> нужен LFN
  const CASE_NAME_LOWER = 0x08, CASE_EXT_LOWER = 0x10;
  const hasLower = (s) => /[a-z]/.test(s) && !/[A-Z]/.test(s);
  const isMixed = (s) => /[a-z]/.test(s) && /[A-Z]/.test(s);
  const OK83 = /^[A-Za-z0-9!#$%&'()\-@^_`{}~]+$/;
  function strToBytes(s, n) {
    const a = new Uint8Array(n);
    for (let i = 0; i < n; i++) a[i] = i < s.length ? (s.charCodeAt(i) & 0xff) : 0x20;
    return a;
  }
  function bytesToAscii(v, o, n) {
    let s = '';
    for (let i = 0; i < n; i++) s += String.fromCharCode(v[o + i] & 0x7f);
    return s;
  }

  class FatDisk {
    constructor(sizeBytes = 64 << 20) {
      this.size = Math.max(MIN_SIZE, Math.ceil(sizeBytes / SS) * SS);
      this._calc();
      this.bytes = new Uint8Array(this.size);
      this._format();
    }

    /* ---------------- геометрия ---------------- */
    _calc() {
      const totalSec = Math.floor(this.size / SS);
      const vs = totalSec - PART_LBA;      // размер тома (раздела) в секторах
      // D — число секторов данных = число кластеров (SPC=1); FAT: D+2 записи
      let f = Math.max(1, Math.ceil((vs - RS + 2) * 4 / SS));
      for (let i = 0; i < 32; i++) {
        const nf = Math.max(1, Math.ceil((vs - RS - NUM_FATS * f + 2) * 4 / SS));
        if (nf === f) break;
        f = nf;
      }
      const D = vs - RS - NUM_FATS * f;
      if (D < 0xFFF5) throw new Error('FatDisk: слишком мал для FAT32 (кластеров ' + D + ')');
      this.vs = vs;
      this.fatSec = f;
      this.dataSec = D;                    // кластеры: 2..D+1 (как MaxCluster+1 в EDK2)
      this.lastCluster = D + 1;
      this.bootLba = PART_LBA;
      this.fatLba = PART_LBA + RS;
      this.dataLba = this.fatLba + NUM_FATS * f;
      this.rootCluster = 2;
    }

    /* ---------------- доступ к образу ---------------- */
    _u8(o) { return this.bytes[o]; }
    _setU8(o, v) { this.bytes[o] = v & 0xff; }
    _u16(o) { const b = this.bytes; return b[o] | (b[o + 1] << 8); }
    _setU16(o, v) { v &= 0xffff; const b = this.bytes; b[o] = v & 0xff; b[o + 1] = v >>> 8; }
    _u32(o) { const b = this.bytes; return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }
    _setU32(o, v) { v >>>= 0; const b = this.bytes; b[o] = v & 0xff; b[o + 1] = (v >>> 8) & 0xff; b[o + 2] = (v >>> 16) & 0xff; b[o + 3] = (v >>> 24) & 0xff; }
    clusterLba(c) { return this.dataLba + (c - 2); }

    /* ---------------- FAT ---------------- */
    fatGet(c) { return this._u32(this.fatLba * SS + c * 4) & 0x0FFFFFFF; }
    fatSet(c, v) {
      v &= 0x0FFFFFFF;
      this._setU32(this.fatLba * SS + c * 4, v);
      this._setU32((this.fatLba + this.fatSec) * SS + c * 4, v);   // зеркало (ExtFlags=0 — mirror on)
    }
    chainOf(head) {
      const out = [];
      let c = head, guard = 0;
      while (c >= 2 && c <= this.lastCluster && guard++ <= this.dataSec + 1) {
        out.push(c);
        const n = this.fatGet(c);
        if (n < 2 || n >= SPECIAL) break;
        c = n;
      }
      return out;
    }
    // n свободных кластеров в цепь; null — места нет (ничего не меняет)
    alloc(n) {
      if (!n) return { head: 0, list: [] };
      const list = [];
      for (let c = 2; c <= this.lastCluster && list.length < n; c++)
        if (this.fatGet(c) === 0) list.push(c);
      if (list.length < n) return null;
      for (let i = 0; i < list.length; i++) this.fatSet(list[i], EOC);   // предварительно EOC
      for (let i = 0; i + 1 < list.length; i++) this.fatSet(list[i], list[i + 1]);
      return { head: list[0], list };
    }
    freeChain(head) {
      for (const c of this.chainOf(head)) this.fatSet(c, 0);
    }
    freeCount() {
      let n = 0;
      for (let c = 2; c <= this.lastCluster; c++) if (this.fatGet(c) === 0) n++;
      return n;
    }

    /* ---------------- формат ---------------- */
    _format() {
      const b = this.bytes;
      b.fill(0);
      // MBR: PARTITION_RECORD[0] в 0x1BE (PartitionData.c: MBR_PART_ENTRY_OFFSET),
      // подпись 0x55AA в 0x1FE. PartitionDxe/Mbr.c:PartitionValidMbr проверяет
      // только подпись, OSIndicator!=0, SizeInLBA!=0, отсутствие перекрытий и
      // EndingLBA<=LastLba; BootIndicator и CHS — нет.
      const mbr = 0x1BE;
      b[mbr + 1] = 0x00; b[mbr + 2] = 0x02; b[mbr + 3] = 0x00;   // start CHS (0,1,1)-ish
      b[mbr + 4] = 0x0C;                                          // FAT32 with LBA
      b[mbr + 5] = 0xFE; b[mbr + 6] = 0xFF; b[mbr + 7] = 0xFF;    // end CHS (потолок, как mkfs)
      this._setU32(mbr + 8, PART_LBA);
      this._setU32(mbr + 12, this.vs);
      this._setU32(0x1B8, 0x454D5501);                            // UniqueMbrSignature (в DevicePath)
      this._setU16(SS - 2, 0xAA55);
      // загрузочный сектор тома (BPB)
      const bs = this.bootLba * SS;
      b[bs] = 0xEB; b[bs + 1] = 0x58; b[bs + 2] = 0x90;           // jmp short 0x5a; nop (как mkfs.vfat)
      b.set(strToBytes('MSWIN4.1', 8), bs + 3);                   // OemId
      this._setU16(bs + 11, SS);
      this._setU8(bs + 13, 1);                                    // SecPerClus
      this._setU16(bs + 14, RS);
      this._setU8(bs + 16, NUM_FATS);
      this._setU16(bs + 17, 0);                                   // RootEntCnt=0 (FAT32)
      this._setU16(bs + 19, 0);                                   // TotSec16
      this._setU8(bs + 21, 0xF8);                                 // Media
      this._setU16(bs + 22, 0);                                   // FATSz16=0 => FAT32
      this._setU16(bs + 24, 63);
      this._setU16(bs + 26, 255);
      this._setU32(bs + 28, PART_LBA);                            // HidSecCnt
      this._setU32(bs + 32, this.vs);                             // TotSec32
      this._setU32(bs + 36, this.fatSec);                         // FATSz32
      this._setU16(bs + 40, 0);                                   // ExtFlags: FAT0 активна, зеркало вкл.
      this._setU16(bs + 42, 0);                                   // FSVersion
      this._setU32(bs + 44, this.rootCluster);
      this._setU16(bs + 48, 1);                                   // FSInfo
      this._setU16(bs + 50, 6);                                   // BackupBootSec
      this._setU8(bs + 64, 0x80);                                 // DrvNum
      this._setU8(bs + 65, 0x00);                                 // CurrentHead (без dirty-бита)
      this._setU8(bs + 66, 0x29);                                 // BootSig
      this._setU32(bs + 67, 0x454D5501);                          // VolSerial
      b.set(strToBytes(VOL_LABEL, 11), bs + 71);
      b.set(strToBytes('FAT32   ', 8), bs + 79);
      this._setU16(bs + 510, 0xAA55);
      // FAT: [0] — media, [1] — чистый том
      this.fatSet(0, 0x0FFFFFF8);
      this.fatSet(1, 0x0FFFFFFF);
      this.fatSet(this.rootCluster, EOC);
      // корень: запись метки тома
      this._writeVolumeLabel();
      // FSInfo + резервные копии загрузочного и FSInfo секторов
      this._writeFsInfo();
      b.set(b.subarray(bs, bs + SS), (PART_LBA + 6) * SS);
      b.set(b.subarray((PART_LBA + 1) * SS, (PART_LBA + 2) * SS), (PART_LBA + 7) * SS);
    }
    _writeVolumeLabel() {
      const o = this.clusterLba(this.rootCluster) * SS;
      this.bytes.set(strToBytes(VOL_LABEL, 11), o);
      this._setU8(o + 11, A_VOL);
      const d = new Date();
      this._setU16(o + 13, dosTime(d)); this._setU16(o + 15, dosDate(d));
      this._setU16(o + 18, dosDate(d));
      this._setU16(o + 22, dosTime(d)); this._setU16(o + 24, dosDate(d));
    }
    _writeFsInfo() {
      const o = (PART_LBA + 1) * SS;
      this._setU32(o + 0x000, 0x41615252);                        // Signature
      this._setU32(o + 0x1E0, 0x61417272);                        // InfoBeginSignature
      this._setU32(o + 0x1E4, this.freeCount());                  // ClusterCount (EDK2-порядок полей)
      let hint = this.lastCluster + 1;                            // «нет свободных» — корректно по Init.c:439
      for (let c = 2; c <= this.lastCluster; c++) if (this.fatGet(c) === 0) { hint = c; break; }
      this._setU32(o + 0x1E8, hint);                              // NextCluster
      this._setU32(o + 0x1F8, 0xAA550000);                        // InfoEndSignature
      this.bytes.set(this.bytes.subarray(o, o + SS), (PART_LBA + 7) * SS);
    }

    /* ---------------- каталог (живой разбор) ---------------- */
    _slotAbs(chain, idx) { return this.clusterLba(chain[Math.floor(idx / 16)]) * SS + (idx % 16) * 32; }
    _lfnChars(abs) {
      let s = '';
      for (const [off, n] of [[1, 5], [14, 6], [28, 2]])
        for (let i = 0; i < n; i++) {
          const c = this._u16(abs + off + i * 2);
          if (c === 0x0000 || c === 0xFFFF) return s;
          s += String.fromCharCode(c);
        }
      return s;
    }
    // все записи каталога (по умолчанию корень): {abs, lfnAbs[], name, short, size, cluster, attr}
    dirEntries(dirCluster) {
      const chain = this.chainOf(dirCluster == null ? this.rootCluster : dirCluster);
      const total = chain.length * 16;
      const out = [];
      let pend = [];
      for (let idx = 0; idx < total; idx++) {
        const abs = this._slotAbs(chain, idx);
        const b0 = this._u8(abs);
        if (b0 === 0x00) { pend = []; continue; }
        if (b0 === 0xE5) { pend = []; continue; }
        const attr = this._u8(abs + 11);
        if (attr === A_LFN) {
          pend.push({ abs, ord: b0 & 0x3f, chk: this._u8(abs + 13), chars: this._lfnChars(abs) });
          continue;
        }
        if (attr === A_VOL) { pend = []; continue; }
        let name = null, lfnAbs = [];
        if (pend.length) {
          const chk = lfnChecksum(this.bytes.subarray(abs, abs + 11));
          if (pend.every((p) => p.chk === chk)) {
            pend.sort((x, y) => x.ord - y.ord);
            if (pend[pend.length - 1].ord === pend.length) {      // блок не изуродован
              name = pend.map((p) => p.chars).join('');
              lfnAbs = pend.map((p) => p.abs);
            }
          }
          pend = [];
        }
        const base0 = bytesToAscii(this.bytes, abs, 8).replace(/ +$/, '');
        const ext0 = bytesToAscii(this.bytes, abs + 8, 3).replace(/ +$/, '');
        /* CaseFlag короткой записи (EDK2 FatGetFileNameViaCaseFlag): 0x08 — имя в
         * нижнем регистре, 0x10 — расширение; иначе верхний */
        const cf = this._u8(abs + 12);
        const base = (cf & 0x08) ? base0.toLowerCase() : base0;
        const ext = (cf & 0x10) ? ext0.toLowerCase() : ext0;
        out.push({
          abs, lfnAbs,
          short: base0 + (ext0 ? '.' + ext0 : ''),
          short11: bytesToAscii(this.bytes, abs, 11),
          name: name || base + (ext ? '.' + ext : ''),
          size: this._u32(abs + 28),
          cluster: (((this._u16(abs + 20) << 16) | this._u16(abs + 26)) >>> 0),
          attr,
        });
      }
      return out;
    }
    /* путь -> {dir: [сегменты], name}; '/'-разделитель; 'Docs/Sub/f.txt' */
    _splitPath(path) {
      const parts = String(path).replace(/\\/g, '/')
        .split('/').map((s) => s.trim()).filter((s) => s && s !== '.')
        .map(cleanSeg).filter((s) => s);
      if (!parts.length) return null;
      const name = parts.pop();
      if (!name || name === '..') return null;
      return { dir: parts, name };
    }
    _findIn(cluster, name) {
      const lc = String(name).toLowerCase();
      return this.dirEntries(cluster).find((e) => e.name.toLowerCase() === lc) || null;
    }
    _find(path) {
      const sp = this._splitPath(path);
      if (!sp) return null;
      const head = this._dirCluster(sp.dir, false);
      if (head == null) return null;
      return this._findIn(head, sp.name);
    }
    /* кластер каталога по сегментам пути; create — достроить недостающие */
    _dirCluster(dirParts, create) {
      let head = this.rootCluster;
      for (const part of (dirParts || [])) {
        const e = this._findIn(head, part);
        if (e && (e.attr & A_DIR)) { head = e.cluster; continue; }
        if (!create) return null;
        head = this._createDir(part, head);
        if (head == null) return null;
      }
      return head;
    }

    /* ---------------- файлы ---------------- */
    _listDir(path, wantDir) {
      const parts = String(path || '').replace(/\\/g, '/')
        .split('/').map((s) => s.trim()).filter((s) => s && s !== '.')
        .map(cleanSeg).filter((s) => s);
      const head = this._dirCluster(parts, false);
      if (head == null) return [];
      return this.dirEntries(head)
        .filter((e) => !(e.attr & A_VOL) && !!(e.attr & A_DIR) === wantDir)
        .map((e) => ({ name: e.name, size: e.size, attr: e.attr, cluster: e.cluster }))
        .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    }
    listFiles(path) { return this._listDir(path, false); }
    listDirs(path) { return this._listDir(path, true); }
    /* дерево всего тома: [{path, dir, size, attr}] (каталоги перед содержимым) */
    listTree() {
      const out = [];
      const walk = (pfx, head) => {
        const es = this.dirEntries(head)
          .filter((e) => !(e.attr & A_VOL))
          .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
        for (const e of es) {
          if (e.attr & A_DIR) {
            out.push({ path: pfx + e.name, dir: true, size: 0, attr: e.attr });
            if (pfx.length < 64) walk(pfx + e.name + '/', e.cluster);   // защита от цикла
          } else out.push({ path: pfx + e.name, dir: false, size: e.size, attr: e.attr });
        }
      };
      walk('', this.rootCluster);
      return out;
    }
    exportTree() {
      const dirs = [], files = [];
      for (const e of this.listTree()) {
        if (e.dir) dirs.push(e.path);
        else { const b = this.readFile(e.path); if (b) files.push({ name: e.path, bytes: b }); }
      }
      return { dirs, files };
    }
    mkdir(path) {
      const parts = String(path || '').replace(/\\/g, '/')
        .split('/').map((s) => s.trim()).filter((s) => s && s !== '.')
        .map(cleanSeg).filter((s) => s);
      if (!parts.length) return { ok: false, error: 'bad name' };
      const name = parts.pop();
      const parent = this._dirCluster(parts, true);
      if (parent == null) return { ok: false, error: 'no space' };
      const ex = this._findIn(parent, name);
      if (ex && (ex.attr & A_DIR)) return { ok: true, existed: true, name };
      const c = this._createDir(name, parent);
      return c == null ? { ok: false, error: 'no space' } : { ok: true, name };
    }
    readFile(path) {
      const e = this._find(path);
      if (!e || (e.attr & (A_DIR | A_VOL))) return null;
      const out = new Uint8Array(e.size);
      let done = 0;
      for (const c of this.chainOf(e.cluster)) {
        if (done >= e.size) break;
        const n = Math.min(SS, e.size - done);
        const lba = this.clusterLba(c) * SS;
        out.set(this.bytes.subarray(lba, lba + n), done);
        done += n;
      }
      return out;
    }
    // вставка/замена файла по пути ('Docs/Notes.txt', каталоги создаются);
    // нет места -> рост образа x2 с переносом дерева
    insertFile(path, data, _replay) {
      const sp = this._splitPath(path);
      if (!sp || sp.name === '.' || sp.name === '..') return { ok: false, error: 'bad name' };
      const bytes = data instanceof Uint8Array ? data : new Uint8Array(data || 0);
      const parent = this._dirCluster(sp.dir, true);
      if (parent == null) {
        if (_replay) return { ok: false, error: 'no dir space' };
        return this._growWith(path, bytes);
      }
      const old = this._findIn(parent, sp.name);
      if (old && (old.attr & A_DIR)) return { ok: false, error: 'is a directory' };
      if (old) this._deleteEntry(old);

      const short = this._makeShort(sp.name, parent);
      const slotsNeeded = short.lfnCount + 1;
      const needData = Math.ceil(bytes.length / SS);
      if (this.freeCount() < needData + 2) {
        if (_replay) return { ok: false, error: 'no space' };
        return this._growWith(path, bytes);
      }
      const slots = this._reserveDirSlots(slotsNeeded, parent);
      if (!slots) {
        if (_replay) return { ok: false, error: 'no dir space' };
        return this._growWith(path, bytes);
      }
      let head = 0;
      if (needData > 0) {
        const a = this.alloc(needData);
        if (!a) { this._freeSlotRun(slots); return _replay ? { ok: false, error: 'no space' } : this._growWith(path, bytes); }
        head = a.head;
        let done = 0;
        for (const c of a.list) {
          const lba = this.clusterLba(c) * SS;
          const n = Math.min(SS, bytes.length - done);
          this.bytes.set(bytes.subarray(done, done + n), lba);
          if (n < SS) this.bytes.fill(0, lba + n, lba + SS);
          done += n;
        }
      }
      this._writeEntries(slots, sp.name, short, head, bytes.length);
      this._writeFsInfo();
      return { ok: true, name: sp.name, short: short.text };
    }
    removeFile(name) {
      const e = this._find(name);
      if (!e || (e.attr & (A_DIR | A_VOL))) return false;
      this._deleteEntry(e);
      this._writeFsInfo();
      return true;
    }
    _deleteEntry(e) {
      if (e.cluster >= 2) this.freeChain(e.cluster);
      this._setU8(e.abs, 0xE5);
      for (const a of e.lfnAbs) this._setU8(a, 0xE5);
    }

    // 8.3 без коллизий + признак необходимости LFN (уникальность в каталоге dirCluster)
    _makeShort(name, dirCluster) {
      const canon = sanitize83(name);
      const dot = name.indexOf('.');
      const baseRaw = dot < 0 ? name : name.slice(0, dot);
      const extRaw = dot < 0 ? '' : name.slice(dot + 1);
      /* имя ложится в 8.3 без потерь, если точка одна, длина в норме и символы
       * допустимы; регистр (весь нижний / весь верхний) передаётся CaseFlag'ом,
       * смешанный регистр — только LFN (как FatSetCaseFlag в EDK2) */
      const fits = dot === name.lastIndexOf('.') && baseRaw.length <= 8 && extRaw.length <= 3 &&
        baseRaw !== '' && OK83.test(baseRaw) && (extRaw === '' || OK83.test(extRaw));
      const mixed = isMixed(baseRaw) || isMixed(extRaw);
      let caseFlag = 0;
      if (fits && !mixed) {
        if (hasLower(baseRaw)) caseFlag |= CASE_NAME_LOWER;
        if (hasLower(extRaw)) caseFlag |= CASE_EXT_LOWER;
      }
      let needLfn = !fits || mixed;
      const used = new Set(this.dirEntries(dirCluster).map((e) => e.short11.toUpperCase()));
      /* под LFN короткое имя — генерированное NAME~N (спека), а не усечённое:
       * усечение могло бы совпасть с реальным файлом */
      let base = canon.base || 'FILE', ext = canon.ext;
      if (needLfn) base = base.slice(0, 6) || 'FILE';
      let text = base.padEnd(8, ' ') + ext.padEnd(3, ' ');
      if (needLfn || used.has(text)) {
        for (let n = 1; n < 100000; n++) {
          text = (base.slice(0, Math.max(1, 7 - String(n).length)) + '~' + n).padEnd(8, ' ') + ext.padEnd(3, ' ');
          if (!used.has(text)) break;
        }
        /* короткое имя переписано на NAME~N, значит само имя им передаётся уже
         * только через LFN: иначе гость прочитал бы HELLO~1.TXT вместо hello.txt */
        if (!needLfn) { needLfn = true; caseFlag = 0; }
      }
      /* +1 на терминатор: 13 символов имени дают второй блок с 0x0000+0xFFFF,
       * как это делает Windows/Linux fat */
      const lfnCount = needLfn ? Math.ceil((name.length + 1) / 13) : 0;
      return { text, caseFlag, base: text.slice(0, 8).trimEnd(), ext: text.slice(8).trimEnd(), lfnCount };
    }

    // run из need свободных (0x00/0xE5) слотов каталога; при нужде добивает его цепь кластером
    _reserveDirSlots(need, dirCluster) {
      const dir = dirCluster == null ? this.rootCluster : dirCluster;
      for (let grow = 0; grow <= this.dataSec; grow++) {
        const chain = this.chainOf(dir);
        const total = chain.length * 16;
        let runStart = -1;
        for (let idx = dir === this.rootCluster ? 1 : 0; idx <= total; idx++) {  // слот 0 корня — метка тома
          let free = false;
          if (idx < total) {
            const b0 = this._u8(this._slotAbs(chain, idx));
            free = b0 === 0x00 || b0 === 0xE5;
          }
          if (free) { if (runStart < 0) runStart = idx; if (idx - runStart + 1 >= need) return this._takeSlotRun(chain, runStart, need); }
          else runStart = -1;
        }
        // добить корень одним кластером
        const tail = chain[chain.length - 1];
        const a = this.alloc(1);
        if (!a) return null;
        this.fatSet(tail, a.head);                                // link (alloc поставил EOC сам)
        this.bytes.fill(0, this.clusterLba(a.head) * SS, this.clusterLba(a.head) * SS + SS);
      }
      return null;
    }
    _takeSlotRun(chain, start, need) {
      const absList = [];
      for (let i = 0; i < need; i++) absList.push(this._slotAbs(chain, start + i));
      return { absList, chain };
    }
    _freeSlotRun(slots) { /* слоты ещё не помечены занятыми — освобождать нечего */ void slots; }

    /* создать подкаталог name в parentCluster; возвращает кластер каталога.
     * Точечные записи ('.', '..') не пишем: FatPkg разрешает '..' по дереву
     * открытых каталогов, перечисление их не требует */
    _createDir(name, parentCluster) {
      const short = this._makeShort(name, parentCluster);
      const a = this.alloc(1);
      if (!a) return null;
      this.bytes.fill(0, this.clusterLba(a.head) * SS, this.clusterLba(a.head) * SS + SS);
      const slots = this._reserveDirSlots(short.lfnCount + 1, parentCluster);
      if (!slots) { this.freeChain(a.head); return null; }
      this._writeEntries(slots, name, short, a.head, 0, A_DIR | A_ARC);
      this._writeFsInfo();
      return a.head;
    }

    _writeEntries(slots, name, short, cluster, size, attr) {
      const { absList } = slots;
      const name11 = strToBytes(short.text, 11);
      const chk = lfnChecksum(name11);
      const d = new Date();
      let k = 0;
      if (short.lfnCount) {
        /* UCS-2 буфер имени: терминатор 0x0000 и 0xFFFF до кратного 13 символам
         * (FatWriteLongNameEntry делает так же); блок стоит ПЕРЕД короткой записью
         * в обратном порядке — первой идёт запись с ordinal|0x40 */
        const units = [];
        for (let i = 0; i < name.length; i++) units.push(name.charCodeAt(i) & 0xffff);
        units.push(0x0000);
        while (units.length % 13 !== 0) units.push(0xffff);
        for (let ord = short.lfnCount; ord >= 1; ord--) {
          const abs = absList[k++];
          this.bytes.fill(0, abs, abs + 32);           // Type (@12) и MustBeZero (@26) = 0
          this._setU8(abs, ord | (ord === short.lfnCount ? 0x40 : 0));
          this._setU8(abs + 11, A_LFN);
          this._setU8(abs + 13, chk);
          for (let i = 0; i < 13; i++) {               // 5 + 6 + 2 символа в трёх полях
            const off = i < 5 ? 1 + i * 2 : i < 11 ? 14 + (i - 5) * 2 : 28 + (i - 11) * 2;
            this._setU16(abs + off, units[(ord - 1) * 13 + i]);
          }
        }
      }
      const abs = absList[k];
      this.bytes.fill(0, abs, abs + 32);
      this.bytes.set(name11, abs);
      this._setU8(abs + 11, attr === undefined ? A_ARC : attr);
      this._setU8(abs + 12, short.caseFlag | 0);      // 0x08 имя in lower, 0x10 ext in lower; под LFN — 0
      this._setU16(abs + 13, dosTime(d)); this._setU16(abs + 15, dosDate(d));
      this._setU16(abs + 18, dosDate(d));
      this._setU16(abs + 22, dosTime(d)); this._setU16(abs + 24, dosDate(d));
      /* Стандартный раскладка MS DIR-записи: FstClusHI = u16@20, FstClusLO = u16@26
       * (EDK2 FAT_DIRECTORY_ENTRY, FatPkg/EnhancedFatDxe/FatFileSystem.h) */
      this._setU16(abs + 20, (cluster >>> 16) & 0xffff);
      this._setU16(abs + 26, cluster & 0xffff);
      this._setU32(abs + 28, size);
    }

    /* ---------------- рост ---------------- */
    _growWith(path, bytes) {
      const carry = this.exportTree();            // дерево с путями (dirs + files)
      const oldSize = this.size;
      this.size = oldSize * 2;
      this._calc();
      this.bytes = new Uint8Array(this.size);
      this._format();
      for (const d of carry.dirs) this.mkdir(d);
      for (const c of carry.files) {
        const r = this.insertFile(c.name, c.bytes, true);
        if (!r.ok) return { ok: false, error: 'grow replay failed: ' + c.name };
      }
      const r = this.insertFile(path, bytes, true);
      if (r.ok) r.grew = oldSize;
      return r;
    }

    info() {
      const free = this.freeCount();
      const usable = this.dataSec;                    // кластеров 2..lastCluster
      return {
        type: 'FAT32', bytes: this.size, volumeBytes: this.vs * SS,
        clusters: usable, free, used: usable - free,
        files: this.listTree().filter((e) => !e.dir).length,
      };
    }
  }

  global.FatDisk = FatDisk;
  FatDisk.sanitize83 = sanitize83;
  FatDisk.cleanName = cleanName;
  if (typeof module !== 'undefined' && module.exports) module.exports = { FatDisk };
})(typeof globalThis !== 'undefined' ? globalThis : this);
