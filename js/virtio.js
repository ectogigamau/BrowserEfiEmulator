/* js/virtio.js — host-эмуляция virtio-blk (legacy PCI, спецификация 0.9.5).
 *
 * Гостевой стек (всё из FD, на стороне эмулируемого железа ничего нет):
 *   PciBusDxe -> VirtioPciDeviceDxe (VirtioPciIo) -> VirtioBlkDxe (EFI_BLOCK_IO)
 *   -> DiskIoDxe -> PartitionDxe -> FatPkg.
 * Устройство: BAR0 = IO, 256 байт; PCI ID 1AF4:1001 rev 0, subsystem 1AF4:0002
 * (VirtioPciDevice.Supported: VID 0x1AF4, DID 0x1000..0x103F, RevisionID 0;
 *  VirtioBlk driver binding: SubSystemDeviceId == VIRTIO_SUBSYSTEM_BLOCK_DEVICE).
 *
 * Раскладка BAR0 (OvmfPkg/Include/IndustryStandard/Virtio095.h):
 *   0x00 u32 DeviceFeatures   0x04 u32 GuestFeatures
 *   0x08 u32 QueueAddress(PFN) 0x0C u16 QueueSize  0x0E u8 QueueSelect
 *   0x10 u16 QueueNotify      0x12 u8 DeviceStatus 0x13 u8 ISRStatus (read-clear)
 *   0x14.. специфичная конфигурация (VIRTIO_DEVICE_SPECIFIC_CONFIGURATION_OFFSET_PCI=20,
 *          MSI-X не используем) — VIRTIO_BLK_CONFIG: Capacity u64 @0x14,
 *          SizeMax @0x1C, SegMax @0x20, Cyl @0x24, Heads @0x26, Sect @0x27,
 *          BlkSize u32 @0x28, Topology @0x2C.
 * 64-битные поля VirtioPciIoRead/Write режет на два 32-битных порта (VirtioPciDevice.c:86-127),
 * 1-байтовые чтения capacity тоже возможны — модель регистров побайтная.
 *
 * Кольцо split-queue 0.9.5 (VirtioLib.c VirtioInitVirtQueue):
 *   desc  = PFN<<12 (16B: addr u64, len u32, flags u16, next u16)
 *   avail = desc + 16*QS (flags,idx u16; ring u16[QS]; used_event u16)
 *   used  = align4096(avail + 6 + 2*QS) (flags,idx u16; elem{id,len u32}[QS])
 * Запрос blk: desc0=hdr(16B: type u32, rsv u32, sector u64) -> данные ->
 * последний desc=status(1B, device-writable). used.len включает байт статуса.
 * VIRTIO_BLK_T_IN=0/OUT=1/FLUSH=4; статусы OK=0/IOERR=1/UNSUPP=2.
 *
 * Прерывания не нужны: VirtioBlkDxe опрашивает used.ring через VirtioFlush.
 * Носитель — «живой» Uint8Array (getImage()), смена содержимого гостем
 * пишется прямо в него; смена самого образа/размера — по Reset (как fw_cfg).
 */
(function (global) {
  'use strict';

  const F_RO = 0x20;        // VIRTIO_BLK_F_RO  (BIT5)
  const F_BLK_SIZE = 0x40;  // VIRTIO_BLK_F_BLK_SIZE (BIT6)
  const F_FLUSH = 0x200;    // VIRTIO_BLK_F_FLUSH (BIT9)
  const CFG = 0x14;         // начало VIRTIO_BLK_CONFIG в BAR0
  const QS = 256;           // размер очереди (как QEMU legacy)
  const T_IN = 0, T_OUT = 1, T_FLUSH = 4;
  const S_OK = 0, S_IOERR = 1, S_UNSUPP = 2;
  const D_NEXT = 0x1, D_WRITE = 0x2;
  const ST_ACK = 1, ST_DRIVER = 2;

  class VirtioBlkDev {
    // getImage: () => Uint8Array | null — текущий образ диска (host-side носитель)
    constructor(getImage, opts = {}) {
      this.getImage = getImage;
      this.forceReadOnly = !!opts.readOnly;
      this.status = 0;
      this.guestFeatures = 0;
      this.queueSel = 0;
      this.pfn = 0;
      this.lastAvail = 0;
      this.mem = null;                    // Memory (ovmf.js), задаётся движком
      this.stats = { in: 0, out: 0, flush: 0, err: 0, lba: new Set() };
    }

    setMem(mem) { this.mem = mem; }

    get features() {
      let f = F_BLK_SIZE;
      if (this.forceReadOnly) f |= F_RO;
      else f |= F_FLUSH;
      return f;
    }
    // секторов в текущем носителе (0 — «нет диска»: VirtioBlk не привяжется)
    get capacity() {
      const img = this.getImage();
      return img ? Math.floor(img.length / 512) : 0;
    }

    /* ---------- регистровая модель (побайтная, LE) ---------- */
    _regByte(off) {
      switch (off) {
        case 0x00: return this.features & 0xff;
        case 0x01: return (this.features >>> 8) & 0xff;
        case 0x02: case 0x03: return 0;
        case 0x04: return this.guestFeatures & 0xff;
        case 0x05: return (this.guestFeatures >>> 8) & 0xff;
        case 0x06: case 0x07: return 0;
        case 0x08: case 0x09: case 0x0a: case 0x0b:
          return (this.pfn >>> (8 * (off - 8))) & 0xff;
        case 0x0c: return this.queueSel === 0 ? QS & 0xff : 0;
        case 0x0d: return this.queueSel === 0 ? (QS >>> 8) & 0xff : 0;
        case 0x0e: return this.queueSel & 0xff;
        case 0x12: return this.status & 0xff;
        case 0x13: return 0;              // ISR: прерываний не генерируем; чтение гасит
        default: return this._cfgByte(off);
      }
    }
    _cfgByte(off) {
      const rel = off - CFG;
      if (rel < 0) return 0;
      const cap = BigInt(this.capacity);
      if (rel < 8) return Number((cap >> BigInt(8 * rel)) & 0xffn);       // Capacity
      if (rel < 12) return 0xff;                                          // SizeMax = 0xFFFFFFFF
      if (rel < 16) return (32 >> (8 * (rel - 12))) & 0xff;                // SegMax = 32
      if (rel < 20) return 0;                                              // Cylinders/Heads/Sectors (не объявлены)
      if (rel < 24) return (512 >> (8 * (rel - 20))) & 0xff;               // BlkSize u32 @0x28
      return 0;                                                            // Topology (не объявлен)
    }

    ioRead(off, width) {
      let v = 0;
      for (let i = 0; i < width; i++) v |= this._regByte(off + i) << (8 * i);
      return v >>> 0;
    }

    // Ширина из io() (1/2/4); действия — по адресу регистра, как в VirtioPciFunctions.c
    ioWrite(off, val, width) {
      if (off <= 0x07 && off >= 0x04) { this.guestFeatures = width === 4 ? (val >>> 0) : this.guestFeatures; return; }
      if (off >= 0x08 && off <= 0x0b) {                                   // QueueAddress
        this.pfn = (val >>> 0) & 0xffffffff;
        this.lastAvail = 0;                                               // новый буфер кольца
        return;
      }
      if (off === 0x0e) { this.queueSel = val & 0xff; return; }
      if (off === 0x10 || off === 0x11) { this.notify(); return; }        // QueueNotify (u16)
      if (off === 0x12) {
        if ((val & 0xff) === 0) {                                         // сброс устройства
          this.status = 0; this.pfn = 0; this.guestFeatures = 0; this.lastAvail = 0;
        } else this.status = val & 0xff;
        return;
      }
      // 0x13 (ISR) и конфигурация — write-to-ignore
    }

    /* ---------- обработка avail-кольца ---------- */
    notify() {
      const mem = this.mem;
      if (!mem || !this.pfn || !(this.status & ST_DRIVER)) return;
      const base = this.pfn * 4096;
      const availBase = base + 16 * QS;
      let availIdx = mem.readU16(availBase + 2);
      let guard = 0;
      while (this.lastAvail !== availIdx && guard++ < QS + 1) {
        const head = mem.readU16(availBase + 4 + 2 * (this.lastAvail % QS));
        const usedLen = this._doRequest(base, head);
        // used.elem[idx % QS] = {id, len}; used.idx++
        const usedBase = align4096(availBase + 6 + 2 * QS);
        let usedIdx = mem.readU16(usedBase + 2);
        const slot = usedBase + 4 + 8 * (usedIdx % QS);
        mem.writeU32(slot, head >>> 0);
        mem.writeU32(slot + 4, usedLen >>> 0);
        mem.writeU16(usedBase + 2, (usedIdx + 1) & 0xffff);
        this.lastAvail = (this.lastAvail + 1) & 0xffff;
        availIdx = mem.readU16(availBase + 2);
      }
    }

    _desc(base, idx) {
      const mem = this.mem, d = base + 16 * (idx & 0xffff);
      return {
        idx: idx & 0xffff,
        addr: mem.readU64(d),
        len: mem.readU32(d + 8),
        flags: mem.readU16(d + 12),
        next: mem.readU16(d + 14),
      };
    }

    // один запрос; возвращает длину для used.len (включая байт статуса)
    _doRequest(base, headIdx) {
      const mem = this.mem;
      const chain = [];
      let idx = headIdx, guard = 0;
      for (;;) {
        const d = this._desc(base, idx);
        chain.push(d);
        if (!(d.flags & D_NEXT) || guard++ > QS) break;
        idx = d.next;
      }
      const hdr = chain[0], st = chain[chain.length - 1];
      const data = chain.slice(1, chain.length - 1);
      const finish = (status, wrote) => {
        mem.writeBytes(Number(st.addr), Uint8Array.of(status));
        return (wrote + 1) >>> 0;
      };
      if (chain.length < 2 || hdr.flags & D_WRITE || hdr.len < 16 ||
          !(st.flags & D_WRITE) || st.len < 1 || (chain.length > 1 && st === hdr))
        return finish(S_IOERR, 0);

      const type = mem.readU32(Number(hdr.addr) || hdr.addr) >>> 0;
      const sector = mem.readU64((Number(hdr.addr) || hdr.addr) + 8);
      const dataLen = data.reduce((s, d) => s + d.len, 0);

      if (type === T_FLUSH) { this.stats.flush++; return finish(S_OK, 0); }
      if (type !== T_IN && type !== T_OUT) return finish(S_UNSUPP, 0);
      if (data.length === 0) return finish(S_IOERR, 0);

      const img = this.getImage();
      const cap = BigInt(img ? img.length : 0);
      if (!img || (sector << 9n) + BigInt(dataLen) > cap || dataLen % 512 !== 0) {
        this.stats.err++;
        return finish(S_IOERR, 0);
      }
      // диагностика (UI/тесты): какие сектора трогал гость — ограниченно
      if (this.stats.lba.size < 4096) this.stats.lba.add(Number(sector));
      if (type === T_IN) {
        let s = Number(sector * 512n);
        for (const d of data) { mem.writeBytes(Number(d.addr), img, s, d.len); s += d.len; }
        this.stats.in++;
        return finish(S_OK, dataLen);
      }
      if (this.forceReadOnly) { this.stats.err++; return finish(S_IOERR, 0); }
      let s = Number(sector * 512n);
      for (const d of data) { mem.readInto(Number(d.addr), d.len, img, s); s += d.len; }
      this.stats.out++;
      return finish(S_OK, 0);
    }
  }

  function align4096(x) { return (x + 0xfff) & ~0xfff; }

  global.VirtioBlkDev = VirtioBlkDev;
  if (typeof module !== 'undefined' && module.exports) module.exports = { VirtioBlkDev };
})(typeof globalThis !== 'undefined' ? globalThis : this);
