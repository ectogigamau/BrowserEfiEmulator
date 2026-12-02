/* js/vdisk.js — единый виртуальный диск: один класс владельца для worker
 * (js/emu-worker.js) и inline-режима (js/app.js, fallback для file://).
 *
 * Два режима носителя:
 *   fat — FatDisk (js/fat.js): FAT32 + LFN, файлы, вставленные с хоста;
 *         гость монтирует fs0: своим стеком (OVMF: virtio-blk -> PartitionDxe ->
 *         FatPkg; EmulatorPkg: EMU_BLOCK_IO thunk -> ... -> FatPkg);
 *   raw — непрозрачный Uint8Array (вставленный образ .iso/.img); перекрывает FAT.
 *
 * Носитель отдаётся движку геттером image(): FatDisk при росте меняет .bytes,
 * поэтому геттер читается при каждом обращении гостя, а не один раз при старте.
 * Записи гостя идут прямо в image() (общий буфер), но пересобрать partition/FS
 * кэши гость может только вместе с загрузкой прошивки -> смена образа/файлов
 * становится видна после Start/Reset.
 */
(function (global) {
  'use strict';

  class VDisk {
    constructor() {
      this.fat = null;        // FatDisk | null
      this.raw = null;        // Uint8Array | null (если задан — FAT скрыт)
      this.rawName = '';
      this.ro = false;        // read-only для гостя (эффект со следующего init/Reset)
    }

    image() { return this.raw ? this.raw : (this.fat ? this.fat.bytes : null); }
    mode() { return this.raw ? 'raw' : (this.fat ? 'fat' : 'none'); }

    /* Снимок для UI (вкладка Disk). info == null — диск пустой. */
    snapshot(id) {
      const img = this.image();
      const info = { mode: this.mode(), ro: this.ro, capacity: img ? img.length : 0 };
      let files = [];
      if (this.raw) info.rawName = this.rawName;
      else if (this.fat) {
        const i = this.fat.info();
        Object.assign(info, { type: i.type, volumeBytes: i.volumeBytes, clusters: i.clusters,
                              free: i.free, used: i.used, files: i.files });
        files = this.fat.listTree().filter((e) => !e.dir)
          .map((e) => ({ name: e.path, size: e.size, attr: e.attr }));
      } else return { id, files: [], info: null };
      return { id, files, info };
    }

    /* ---- операции хоста (возвращают результат для события diskResult) ---- */
    addFile(name, bytes) {
      name = String(name || '');
      if (this.raw) return { ok: false, name, error: 'a raw image is loaded — press Clear first' };
      const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      if (!this.fat) this.fat = new global.FatDisk();
      const r = this.fat.insertFile(name, data);
      if (!r.ok) return { ok: false, name, error: String(r.error || 'insert failed') };
      return { ok: true, name: r.name, size: data.length, grew: r.grew ? this.fat.size : undefined };
    }
    removeFile(name) {
      name = String(name || '');
      const ok = !this.raw && !!this.fat && !!this.fat.removeFile(name);
      return { ok, name, error: ok ? undefined : 'file not found' };
    }
    loadRaw(name, bytes) {
      name = String(name || 'disk.img');
      const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      if (!data.length) return { ok: false, name, error: 'empty image' };
      this.raw = data; this.fat = null; this.rawName = name;
      return { ok: true, name, size: data.length, raw: true };
    }
    clear() { this.fat = null; this.raw = null; this.rawName = ''; return { ok: true, cleared: true }; }
    setRo(v) { this.ro = !!v; }

    readFile(name) { return (this.raw || !this.fat) ? null : this.fat.readFile(String(name)); }
    /* Копия всего образа — на хост (download). */
    imageCopy() {
      const src = this.image();
      if (!src) return null;
      return { name: this.raw ? this.rawName : 'virtual.vfat.img', bytes: src.slice() };
    }

    /* ---- перенос состояния во владение (worker-режим: replay в новый worker
     * после Reset, потому что носитель живёт в воркере, а воркер пересоздаётся) ---- */
    exportState() {
      if (this.raw) return { ro: this.ro, raw: { name: this.rawName, bytes: this.raw } };
      if (!this.fat) return { ro: this.ro, raw: null, dirs: [], files: [] };
      const t = this.fat.exportTree();   // files: [{name: путь, bytes}], dirs: [пути]
      return { ro: this.ro, raw: null, dirs: t.dirs, files: t.files };
    }
    importState(st) {
      if (!st) return;
      this.clear();
      this.ro = !!st.ro;
      if (st.raw) { this.loadRaw(st.raw.name, st.raw.bytes); return; }
      const dirs = st.dirs || [], fs = st.files || [];
      if (dirs.length && !this.fat && !fs.length) this.fat = new global.FatDisk();
      for (const d of dirs) { if (this.fat) this.fat.mkdir(d); }   // пустые каталоги тоже
      for (const f of fs) this.addFile(f.name, f.bytes);
    }
  }

  global.VDisk = VDisk;
  if (typeof module !== 'undefined' && module.exports) module.exports = { VDisk };
})(typeof globalThis !== 'undefined' ? globalThis : this);
