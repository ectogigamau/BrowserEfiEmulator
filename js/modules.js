/* js/modules.js — ModuleMonitor: карта загруженных модулей и EFI-протоколов.
 *
 * Источники данных (без изменения поведения гостя):
 *  1. Serial-строки EDK2: «Loading PEIM at 0x… EntryPoint=0x… Имя»,
 *     «Loading DXE CORE at 0x…», «Loading driver at 0x… Имя» — база/точка
 *     входа/имя (из PDB) каждого исполняемого модуля; «Install PPI: …» и
 *     «Register PPI Notify: …» — PPI фазы PEI.
 *     ВАЖНО: DebugLib пишет каждый DEBUG()-вызов отдельным WriteStdOut-куском,
 *     поэтому имя модуля приходит СЛЕДУЮЩИМ куском без перевода строки —
 *     строки доклеиваются состоянием «pending».
 *  2. Зонды вызовов (x86.js probeCall) на адресах функций EFI_BOOT_SERVICES
 *     InstallProtocolInterface/Reinstall/Uninstall/InstallMultiple/
 *     UninstallMultiple — точный перехват установок протоколов с атрибуцией
 *     по адресу CALL-инструкции вызывающего модуля.
 *
 * Как находятся адреса BootServices: DxeCore получает от DxeIpl только
 * HobList (SwitchStack(entry, HobList, NULL, stack) — RDX=0), а таблицы
 * строит сам из СТАТИЧЕСКИХ шаблонов mEfiSystemTableTemplate / mBootServices
 * (см. MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c): выделенная gDxeCoreST
 * указывает именно на шаблон BS, а указатели функций в шаблоне — реальные
 * CoreXxx из .text DxeCore. Поэтому при строке «Loading DXE CORE at …»
 * сканируем образ DxeCore (уже загружен и релоцирован) на сигнатуру
 * 'BOOTSERV' (плюс HeaderSize и попадание указателей в образ) и ставим
 * зонды на найденные адреса.
 * Сам gST (выделенная копия шаблона) ловится одноразовым зондом на точку
 * входа первого DXE-драйвера: DxeCore вызывает EntryPoint(ImageHandle,
 * SystemTable) — RDX = gST.
 *
 * Смещения (x64, UefiSpec.h этого дерева, legacy-макет BS; сигнатуры
 * EFI_SYSTEM_TABLE_SIGNATURE='IBI SYST', EFI_BOOT_SERVICES_SIGNATURE=
 * 'BOOTSERV'): Install=+128, Reinstall=+136, Uninstall=+144,
 * InstallMultiple=+328, UninstallMultiple=+336; BootServices в gST+96.
 * Install(Handle*, Protocol=RDX, Type, Interface), Reinstall(Handle,
 * Old=RDX, New), Uninstall(Handle, Protocol=RDX), Multiple(Handle, List=RDX).
 */
(function (global) {
  'use strict';

  const ST_SIG = 0x5453595320494249n;   // EFI_SYSTEM_TABLE_SIGNATURE 'IBI SYST'
  const BS_SIG = 0x56524553544f4f42n;   // EFI_BOOT_SERVICES_SIGNATURE 'BOOTSERV'
  const BS_SIG_B = [0x42, 0x4f, 0x4f, 0x54, 0x53, 0x45, 0x52, 0x56];
  const ST_BS = 96;                      // &gST->BootServices
  const BS_OFF = {                       // &BootServices->InstallProtocolInterface …
    Install: 128, Reinstall: 136, Uninstall: 144,
    InstallMultiple: 328, UninstallMultiple: 336, Crc32: 344
  };
  // Имя модуля из PDB-строки: всегда заканчивается на .efi (PrintLib меняет .pdb→.efi)
  const NAME_RE = /^[A-Za-z0-9_+\-.()$~ ]{1,64}\.efi$/i;

  const hx = (n) => '0x' + BigInt(n).toString(16).toUpperCase();

  class ModuleMonitor {
    constructor(eng) {
      this.eng = eng;
      this.phase = 'SEC';
      this.modules = [];                 // записи модулей (порядок = порядок загрузки)
      this.protocols = new Map();        // GUID -> Map(запись модуля -> активный счётчик)
      this.gST = 0; this.bs = 0; this.bsAttached = false;
      this.pending = null;               // модуль, ожидающий имя следующим куском
      this.curPeim = null;
      this.stats = { install: 0, reinstall: 0, uninstall: 0, multi: 0, ppi: 0 };
      // Псевдо-модуль ядра PEI: установки PPI до первого PEIM
      this.peiCore = this.add({ name: 'PeiCore', base: 0, entry: 0, phase: 'PEI', pseudo: true });
      this.curPeim = this.peiCore;
      // Перехват serial-строк (до boot(): строки PEI идут и во время boot())
      const self = this;
      const orig = eng.onSerialLine.bind(eng);
      eng.onSerialLine = function (s) { try { self.onLine(s); } catch (e) {} orig(s); };
    }

    /* ------------------------- записи модулей ------------------------- */
    add(rec) {
      const m = Object.assign({
        name: '', base: 0, size: 0, entry: 0, phase: 'DXE', pseudo: false,
        sizeOk: false, protos: new Map(), ppis: new Map()
      }, rec);
      this.modules.push(m);
      if (!m.pseudo) this.readPe(m);
      return m;
    }
    findByBase(base) { return this.modules.find((m) => m.base && m.base === base) || null; }
    moduleAt(addr) {
      for (const m of this.modules)
        if (m.base && addr >= m.base && addr < m.base + Math.max(m.size, 0x40)) return m;
      return null;
    }
    /* PE-заголовок прямо в памяти гостя: SizeOfImage (базы после релокации
     * заголовки не меняются — читать можно в любой момент после загрузки) */
    readPe(m) {
      try {
        const mem = this.eng.mem, b = m.base;
        if (mem.readU16(b) !== 0x5a4d) return;                    // 'MZ'
        const lf = mem.readU32(b + 0x3c);
        if (lf < 0x40 || lf > 0x1000) return;
        if (mem.readU32(b + lf) !== 0x00004550) return;           // 'PE\0\0'
        m.machine = mem.readU16(b + lf + 4);
        const opt = b + lf + 24;
        m.peMagic = mem.readU16(opt);                             // 0x20b = PE32+
        m.size = mem.readU32(opt + 56) >>> 0;
        m.entryRva = mem.readU32(opt + 16) >>> 0;
        m.sizeOk = m.size > 0 && m.size < 0x40000000;
      } catch (e) { /* память ещё не доступна — попробуем позже */ }
    }

    /* --------------------------- serial-строки --------------------------- */
    onLine(raw) {
      const s = String(raw).replace(/[\r\n]+/g, '');
      if (!s) return;
      if (this.pending) {
        if (NAME_RE.test(s)) this.finishName(s);
        else this.pending = null;                                 // имя не пришёл — остаётся запасное
      }
      let m;
      if ((m = /^Loading PEIM at 0x([0-9a-f]+) EntryPoint=0x([0-9a-f]+)\s*(.*)$/i.exec(s)))
        return void this.onLoad('PEI', m);
      if ((m = /^Loading DXE CORE at 0x([0-9a-f]+) EntryPoint=0x([0-9a-f]+)/i.exec(s)))
        return void this.onDxeCore(m);
      if ((m = /^Loading driver at 0x([0-9a-f]+) EntryPoint=0x([0-9a-f]+)\s*(.*)$/i.exec(s)))
        return void this.onLoad('DXE', m);
      if ((m = /^Install PPI: ([0-9a-fA-F-]{36})/.exec(s)))
        return void this.onPpi(m[1], 'inst');
      if ((m = /^Register PPI Notify: ([0-9a-fA-F-]{36})/.exec(s)))
        return void this.onPpi(m[1], 'notify');
      // фаза
      if (/BDS:|BdsEntry/.test(s)) this.phase = 'BDS';
      else if (/Loading (driver|DXE CORE) at/.test(s)) this.phase = 'DXE';
      else if (/DXE IPL Entry/.test(s)) this.phase = 'DXE IPL';
      else if (/Loading PEIM at|PEI_CORE START/.test(s)) this.phase = 'PEI';
    }
    cleanName(raw, phase, base) {
      let n = String(raw || '').trim();
      n = n.replace(/^.*[\\/]/, '');
      if (!n) n = (phase === 'PEI' ? 'PEIM@' : 'driver@') + base.toString(16);
      return n;
    }
    /* имя пришло следующим куском (см. комментарий к NAME_RE) */
    finishName(name) {
      const p = this.pending; this.pending = null;
      p.m.name = name;
      if (p.m.name === 'DxeCore.efi' && p.prevPeim !== undefined) {
        // DxeCore грузится ПСЕВДО-PEIM'ом через PeiServicesLoadImage внутри DxeIpl,
        // не диспетчеризуется PeiCore — атрибуция PPI остаётся на прежнем модуле
        this.curPeim = p.prevPeim;
      }
    }
    onLoad(phase, re) {
      const base = parseInt(re[1], 16), entry = parseInt(re[2], 16);
      this.phase = phase === 'PEI' ? 'PEI' : 'DXE';
      let rec = this.findByBase(base);
      if (rec) {
        if (re[3]) rec.name = this.cleanName(re[3], phase, base);
        if (!rec.sizeOk) this.readPe(rec);
      } else {
        rec = this.add({ name: '', base, entry, phase });
        if (re[3]) rec.name = this.cleanName(re[3], phase, base);
        else this.pending = { m: rec, prevPeim: this.curPeim };
      }
      if (phase === 'PEI') {
        // DxeCore.efi грузится DxeIpl'ом и не диспетчеризуется — на него PPI не вешаем;
        // для pending-случая curPeim ставится сразу, finishName откатит, если имя = DxeCore.efi
        if (rec.name === 'DxeCore.efi' && !this.pending) { /* не PEIM */ }
        else this.curPeim = rec;
      } else {
        // Зонд на точку входа драйвера: DxeCore вызывает
        // EntryPoint(ImageHandle, SystemTable) — RDX = gST. Одноразовый,
        // пока gST не пойман.
        const self = this;
        if (this.eng.cpu && !this.gST) {
          this.eng.cpu.probeCall(entry, function (cpu) {
            if (self.trySetST(Number(cpu.rdx))) cpu.probes.delete(entry);
          });
        }
      }
    }
    onDxeCore(re) {
      const base = parseInt(re[1], 16), entry = parseInt(re[2], 16);
      this.phase = 'DXE';
      let rec = this.findByBase(base);
      if (!rec) rec = this.add({ name: 'DxeCore.efi', base, entry, phase: 'DXE' });
      rec.phase = 'DXE'; rec.entry = entry;
      if (!rec.name || /^PEIM@/.test(rec.name)) rec.name = 'DxeCore.efi';
      this.dxeCore = rec;
      // BS-зонды по шаблону BootServices в образе DxeCore
      this.attachBsFromTemplate(rec);
    }

    /* --------------------------- PPI (PEI) --------------------------- */
    onPpi(guid, kind) {
      const mod = this.curPeim || this.peiCore;
      const g = guid.toUpperCase();
      let v = mod.ppis.get(g);
      if (!v) mod.ppis.set(g, v = { inst: 0, notify: 0 });
      v[kind]++;
      this.stats.ppi++;
    }

    /* --------------------- BootServices: перехват --------------------- */
    /* Поиск шаблона EFI_BOOT_SERVICES в образе DxeCore и постановка зондов
     * на его функции-указатели (адрес CoreXxx; вызовы идут как через gBS->X,
     * так и напрямую внутри DxeCore — зонд срабатывает в обоих случаях). */
    attachBsFromTemplate(rec) {
      if (this.bsAttached || !this.eng.cpu || !rec.size) return false;
      try {
        const mem = this.eng.mem;
        const size = Math.min(rec.size, 0x200000);
        const bytes = mem.readBytes(rec.base, size);
        const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        const need = BS_OFF.UninstallMultiple + 8;
        for (let i = 0; i + need <= bytes.length; i++) {
          let ok = true;
          for (let k = 0; k < 8; k++) if (bytes[i + k] !== BS_SIG_B[k]) { ok = false; break; }
          if (!ok) continue;
          const hdrSize = dv.getUint32(i + 12, true);           // EFI_TABLE_HEADER.Size (после Signature(8)+Revision(4))
          if (hdrSize < need || hdrSize > 0x400) continue;        // sizeof(EFI_BOOT_SERVICES)
          const ptr = (off) => Number(dv.getBigUint64(i + off, true));
          let good = true;
          for (const off of Object.values(BS_OFF))
            if (!(ptr(off) >= rec.base && ptr(off) < rec.base + rec.size)) { good = false; break; }
          if (!good) continue;
          const cpu = this.eng.cpu, self = this;
          const reg = (off, fn) => cpu.probeCall(ptr(off), (c) => { try { fn.call(self, c); } catch (e) {} });
          reg(BS_OFF.Install, this.onBsInstall);
          reg(BS_OFF.Reinstall, this.onBsReinstall);
          reg(BS_OFF.Uninstall, this.onBsUninstall);
          reg(BS_OFF.InstallMultiple, this.onBsInstallMulti);
          reg(BS_OFF.UninstallMultiple, this.onBsUninstallMulti);
          // CalculateCrc32(gDxeCoreST, …): DxeCore считает CRC своей Системной
          // таблицы — RCX и есть gST (запасной путь, основной — RDX точки входа драйвера)
          if (!this.gST) {
            const crcAddr = ptr(BS_OFF.Crc32);
            cpu.probeCall(crcAddr, (c) => { if (self.trySetST(Number(c.rcx))) c.probes.delete(crcAddr); });
          }
          this.bs = rec.base + i;                                 // адрес шаблона = gBS у драйверов
          this.bsAttached = true;
          return true;
        }
      } catch (e) { /* образ ещё не доступен */ }
      return false;
    }
    /* gST — выделенная DxeCore копия шаблона; приходит в RDX точки входа драйвера */
    trySetST(st) {
      try {
        if (!st || st < 0x1000 || this.eng.mem.readU64(st) !== ST_SIG) return false;
        this.gST = st;
        const bs = Number(this.eng.mem.readU64(st + ST_BS));
        if (bs >= 0x1000 && this.eng.mem.readU64(bs) === BS_SIG) this.bs = bs;
        return true;
      } catch (e) { return false; }
    }
    caller(cpu) {
      const at = Number(cpu.instrStart);
      const dc = this.dxeCore;
      return this.moduleAt(at) ||
        (dc && !dc.sizeOk && at >= dc.base && at < dc.base + 0x100000 ? dc : null) ||
        (this.phase === 'DXE' || this.phase === 'BDS' ? dc || this.peiCore : this.curPeim || this.peiCore);
    }
    onBsInstall(cpu) {
      const g = this.eng.readGuid(Number(cpu.rdx));
      this.note('install', g, this.caller(cpu));
    }
    onBsReinstall(cpu) {
      const g = this.eng.readGuid(Number(cpu.rdx));
      this.note('reinstall', g, this.caller(cpu));
    }
    onBsUninstall(cpu) {
      const g = this.eng.readGuid(Number(cpu.rdx));
      this.note('uninstall', g, this.caller(cpu));
    }
    onBsInstallMulti(cpu) { this.noteMulti('install', cpu); }
    onBsUninstallMulti(cpu) { this.noteMulti('uninstall', cpu); }
    noteMulti(op, cpu) {
      const list = Number(cpu.rdx);
      if (!list || list < 0x100) return;
      const mem = this.eng.mem, mod = this.caller(cpu);
      for (let k = 0; k < 64; k++) {
        const gp = Number(mem.readU64(list + k * 16));
        if (!gp || gp < 0x100) break;
        this.note(op, this.eng.readGuid(gp), mod, true);
      }
      this.stats.multi++;
    }
    /* регистрация события установки протокола (mod — запись модуля) */
    note(op, g, mod, noStat) {
      if (!noStat) this.stats[op]++;
      let v = mod.protos.get(g);
      if (!v) mod.protos.set(g, v = { in: 0, out: 0 });
      if (op === 'uninstall') v.out++; else if (op === 'install') v.in++;
      const d = op === 'uninstall' ? -1 : op === 'install' ? 1 : 0;   // reinstall — без изменения
      let mp = this.protocols.get(g);
      if (!mp) this.protocols.set(g, mp = new Map());
      mp.set(mod, (mp.get(mod) || 0) + d);
    }

    /* --------------------------- снимок для UI --------------------------- */
    refresh() {
      for (const m of this.modules) if (!m.pseudo && !m.sizeOk && m.base) this.readPe(m);
      // DxeCore найден, но зонды ещё не встали (например, образ не читался)
      if (!this.bsAttached && this.dxeCore && this.dxeCore.sizeOk) this.attachBsFromTemplate(this.dxeCore);
    }
    snapshot() {
      this.refresh();
      const mods = this.modules.map((m) => ({
        name: m.name, base: m.base, size: m.size, entry: m.entry, phase: m.phase,
        pseudo: !!m.pseudo, sizeOk: !!m.sizeOk,
        protos: [...m.protos.entries()]
          .map(([g, v]) => ({ g, in: v.in, out: v.out }))
          .sort((a, b) => b.in - a.in || (a.g < b.g ? -1 : 1)),
        ppis: [...m.ppis.entries()]
          .map(([g, v]) => ({ g, inst: v.inst, notify: v.notify }))
          .sort((a, b) => (b.inst + b.notify) - (a.inst + a.notify) || (a.g < b.g ? -1 : 1))
      }));
      const protos = [...this.protocols.entries()]
        .map(([g, mp]) => ({
          g,
          providers: [...mp.entries()].filter(([, n]) => n > 0)
            .map(([mod, n]) => ({ name: mod.name || ('@' + mod.base.toString(16)), n }))
            .sort((a, b) => b.n - a.n)
        }))
        .filter((p) => p.providers.length)
        .sort((a, b) => (a.g < b.g ? -1 : 1));
      return {
        phase: this.phase, gST: this.gST, bs: this.bs, bsAttached: this.bsAttached,
        stats: Object.assign({}, this.stats), modules: mods, protocols: protos
      };
    }
  }

  const Api = { ModuleMonitor, ST_SIG, BS_SIG, BS_OFF };
  global.Mods = Api;
  if (typeof module !== 'undefined' && module.exports) module.exports = Api;
})(typeof window !== 'undefined' ? window : globalThis);
