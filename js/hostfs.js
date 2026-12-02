/* js/hostfs.js — файловое хранилище хоста для EFI_SIMPLE_FILE_SYSTEM thunk
 * (EFI-обвязка — buildFileSystemDevice в pei.js, по образцу
 * EmulatorPkg/Win/Host/WinFileSystem.c: host сам отдаёт SIMPLE_FILE_SYSTEM +
 * FILE протоколы, FAT/BlockIo гостю не нужны вовсе).
 *
 * Дерево целиком в памяти: узел = файл (Uint8Array) или каталог (Map).
 * Имена регистронезависимые (как в EFI/Windows), длина произвольная —
 * 8.3 здесь ни при чём. Одна и та же память служит гостю (через протоколы)
 * и вкладке Disk (listFiles/insertFile/readFile/removeFile): гостевые
 * записи ("echo x > fs0:\f.txt") видны в UI сразу, вставки из UI — в fs0:.
 */
(function (global) {
  'use strict';

  const ATTR = { READ_ONLY: 0x01, HIDDEN: 0x02, SYSTEM: 0x04, DIRECTORY: 0x10, ARCHIVE: 0x20 };
  const DEFAULT_CAPACITY = 256 * 1024 * 1024;   // «ёмкость тома» для FileSystemInfo

  const up = (s) => String(s).toUpperCase();

  class FsNode {
    constructor(name, dir, attrs) {
      this.name = String(name);
      this.dir = !!dir;
      this.attrs = attrs >>> 0;
      this.children = dir ? new Map() : null;   // UPPER(name) -> FsNode
      this.parent = null;
      this.bytes = dir ? null : new Uint8Array(0);
      this.len = dir ? 0 : 0;
      const now = Date.now();
      this.ctime = this.atime = this.mtime = now;
    }
  }

  class HostFs {
    constructor(opts) {
      opts = opts || {};
      this.root = new FsNode('', true, ATTR.DIRECTORY);
      this.label = opts.label || 'EFI_EMULATED';
      this.capacity = opts.capacity || DEFAULT_CAPACITY;
    }

    /* ------------------------------ примитивы ------------------------------ */
    child(dir, name) {
      if (!dir || !dir.children) return null;
      return dir.children.get(up(name)) || null;
    }
    mkdir(dir, name) {
      if (!dir || !dir.children || this.child(dir, name)) return null;
      const n = new FsNode(name, true, ATTR.DIRECTORY);
      n.parent = dir;
      dir.children.set(up(name), n);
      dir.mtime = Date.now();
      return n;
    }
    createFile(dir, name, attrs) {
      if (!dir || !dir.children || this.child(dir, name)) return null;
      const n = new FsNode(name, false, (attrs >>> 0) || ATTR.ARCHIVE);
      n.parent = dir;
      dir.children.set(up(name), n);
      dir.mtime = Date.now();
      return n;
    }
    remove(node) {
      if (!node || !node.parent || node === this.root) return false;
      if (node.dir && node.children.size) return false;   // каталог только пустой
      node.parent.children.delete(up(node.name));
      node.parent.mtime = Date.now();
      node.parent = null;
      return true;
    }
    rename(node, newName) {
      newName = HostFs.sanitizeName(newName);
      if (!node || !node.parent || !newName) return false;
      if (node.parent.children.has(up(newName))) return false;   // занято
      node.parent.children.delete(up(node.name));
      node.name = newName;
      node.parent.children.set(up(newName), node);
      node.parent.mtime = Date.now();
      return true;
    }
    /* запись с ростом за EOF (нулями); возврат false — не влезло в «том» */
    writeFile(node, pos, bytes) {
      if (!node || node.dir) return false;
      const need = pos + bytes.length;
      if (need > this.capacity) return false;
      if (need > node.bytes.length) {
        const nb = new Uint8Array(Math.max(need, node.bytes.length * 2 || 4096));
        nb.set(node.bytes.subarray(0, Math.min(pos, node.bytes.length)));
        node.bytes = nb;
      }
      node.bytes.set(bytes, pos);
      if (need > node.len) node.len = need;
      node.mtime = node.atime = Date.now();
      return true;
    }
    truncate(node, size) {
      if (!node || node.dir || size > this.capacity) return false;
      if (size > node.len) this.writeFile(node, node.len, new Uint8Array(size - node.len));
      else { node.len = size; node.mtime = Date.now(); }
      return true;
    }

    sortedChildren(dir) {
      if (!dir || !dir.children) return [];
      return [...dir.children.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    }
    /* маска '*'/'?' (регистронезависимо) — как FindFirstFile в WinHost */
    match(dir, pattern) {
      const re = new RegExp('^' + String(pattern).replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/[*]/g, '.*').replace(/[?]/g, '.') + '$', 'i');
      return this.sortedChildren(dir).filter((n) => re.test(n.name));
    }
    usedBytes(node) {
      node = node || this.root;
      let sum = 0;
      if (node.dir) for (const c of node.children.values()) sum += this.usedBytes(c);
      else sum += node.len;
      return sum;
    }

    /* ------------------------------- UI API -------------------------------- *
     * Вкладка Disk: плоский список корня + доступ к содержимому файлов.      */

    /* [{name, dir, size|null, mtime(ms)}] — верхний уровень тома */
    listFiles() {
      return this.sortedChildren(this.root).map((n) => ({
        name: n.name, dir: n.dir, size: n.dir ? null : n.len, mtime: n.mtime
      }));
    }
    readFile(name) {
      const n = this.child(this.root, HostFs.sanitizeName(name));
      return n && !n.dir ? n.bytes.subarray(0, n.len) : null;
    }
    /* вставка/перезапись файла в корне; имя приводится sanitizeName */
    insertFile(name, content) {
      const clean = HostFs.sanitizeName(name);
      if (!clean) throw new Error('invalid file name');
      let n = this.child(this.root, clean);
      if (n && n.dir) throw new Error('"' + clean + '" is a directory');
      const bytes = content instanceof Uint8Array ? content : new Uint8Array(content || []);
      if (bytes.length > this.capacity) throw new Error('volume full');
      if (!n) n = this.createFile(this.root, clean);
      n.bytes = bytes.slice ? bytes.slice() : new Uint8Array(bytes);
      n.len = bytes.length;
      n.mtime = n.atime = Date.now();
      return { name: n.name, size: n.len };
    }
    removeFile(name) {
      const n = this.child(this.root, HostFs.sanitizeName(name));
      return n ? this.remove(n) : false;
    }
    info() {
      return {
        label: this.label, files: this.root.children.size,
        used: this.usedBytes(), capacity: this.capacity
      };
    }
  }

  /* имя без пути и запрещённых символов Windows/EFI; «.»/«..» не пропускаем */
  HostFs.sanitizeName = function (name) {
    let s = String(name == null ? '' : name)
      .replace(/[\\/:*?"<>|\x00-\x1f]/g, '')
      .replace(/[. ]+$/g, '').trim();
    if (s === '.' || s === '..') s = '';
    return s.length > 255 ? s.slice(0, 255) : s;
  };
  HostFs.ATTR = ATTR;

  global.HostFs = HostFs;
  if (typeof module !== 'undefined' && module.exports) module.exports = { HostFs };
})(typeof window !== 'undefined' ? window : globalThis);
