# BrowserUefiEmulator — run real EDK II firmware in a browser

A firmware-level emulator in plain HTML/JS. It takes a genuine `.fd` image, parses
it the way the platform does (FV → FFS files → sections → PE/TE, Tiano/LZMA) and
**executes the real X86_64 code of the modules straight from the FD** in its own
interpreter. Two firmware targets are supported:

* **EmulatorPkg (X64)** — `FV_RECOVERY.fd`: SEC → PEI_CORE → PEIMs → DXE IPL →
  DXE CORE → DXE drivers, with the EMU_THUNK PPI/protocol layer emulated by the
  host (this is the browser equivalent of WinHost, but no Windows DLLs are used).
* **OVMF (OvmfPkg X64)** — `OVMF.fd` (4 MB): the firmware boots as on a QEMU
  i440FX machine — fw_cfg (+DMA), PCI, 16550 UART, PS/2, CMOS, PM timer, Local
  APIC, QEMU standard PCI VGA and a virtio-blk disk are emulated by the host, and
  OVMF itself brings up its own drivers, BDS menu (UiApp) and EFI Shell.

Everything the guest runs comes from the FD. The host emulates *hardware only*
(memory, IN/OUT, MMIO, devices) plus the thin thunk layer — the guest builds its
own BlockIo → DiskIo → PartitionDxe → FatPkg stack and mounts `fs0:` itself.

![UEFI Shell running inside the emulator](docs/efishell.png)

*`FV_RECOVERY.fd` boots straight into the real EDK II **UEFI Shell** — the `Shell.efi`
application from the FD, on the emulated GOP text console (GraphicsConsoleDxe), with no
host-side GUI of any kind. GOP 800×600 on the canvas, serial console below.*

## Quick start

1. Build the firmware as usual:
   * EmulatorPkg: `build -a X64 -t VS2019 EmulatorPkg/EmulatorPkg.dsc`
   * OVMF: `build -a X64 -t VS2019 OvmfPkg/OvmfPkgX64.dsc`
2. For EmulatorPkg, restore a *clean* FD (WinHost patches the running image in
   place): `node BrowserUefiEmulator/tools/make-fd.js .` → `temp/fd/FV_RECOVERY.fd`
   (or take `Build/EmulatorX64/DEBUG_VS2019/FV/FV_RECOVERY.fd` right after a build).
3. Run the UI (two options):
   * **recommended — over http (emulation in a Web Worker):**
     `node BrowserUefiEmulator/serve.js` → open <http://127.0.0.1:8080/>.
     The engine runs in `js/emu-worker.js`, so the UI stays responsive; the server
     also serves `/fd/FV_RECOVERY.fd` and `/fd/OVMF.fd` for convenience.
   * or just open `BrowserUefiEmulator/index.html` (`file://`) — Workers are blocked
     there, so the engine runs on the main thread in ~50 ms chunks (responsive,
     but slower).
4. Drag the `.fd` onto the window (or "Open firmware .fd…") and press **▶ Start**.

The page never `fetch()`es anything on its own: the image arrives by file
picker/drag-and-drop, or from the built-in copy of a single-file build (below).

Without a browser (Node, for development/diagnostics): `node temp/dxeint3.js
temp\fd\FV_RECOVERY.fd [instr budget] [report]`. Note that `temp/` is an
untracked scratch area — harnesses there may move or disappear.

## Single-file build (one HTML, everything included)

```
node BrowserUefiEmulator/build-single.js [--fd <image>] [--name <name>] [--out <path>]
```

Produces `BrowserUefiEmulator/dist/edk2-emu.html` (~3.4 MB): every `<script src=…>` is
inlined in place, and the FD is zlib-deflated (12.9 MiB → ~2.0 MiB, 15.8%) and
embedded as base64 in `<script id="builtinfd">`. Copy the file anywhere,
double-click it — the page makes no external requests (the only network entry is
the HTML itself).

* Until you open your own `.fd`, the page inflates the built-in image
  (`DecompressionStream('deflate')`) and **starts it automatically**. Opening
  another FD (picker or drop) replaces it; reload the page to get it back. The
  virtual disk and the NV snapshot survive.
* The single file always emulates on the main thread (`window.__EMU_SINGLE__`):
  the Worker lives in a separate `js/emu-worker.js`, and blob Workers from
  `file://` are blocked by browsers. For Worker speed use `serve.js` + `index.html`.
* `--fd` lets you bake in a different image, e.g.
  `--fd ../Build/OvmfX64/DEBUG_VS2019/FV/OVMF.fd`.
* `dist/` is git-ignored; the artifact is not committed (force-add on purpose).

## UI

Header: **Start / ⏸ Pause / Step / ⟲ Reset** (Reset recreates the backend VM from
scratch), a **NV** checkbox (persist the FD's NV area to localStorage; it has no
effect for OVMF, whose variables are RAM-only), **Clear NV**, **Fast
decompression** (EmulatorPkg only, see below), and live POST code / phase /
instruction counter / RIP.

Main area: the GOP screen (canvas) plus a serial console; for OVMF the console is
an 80×25 ANSI terminal (TerminalDxe output) — click it and type to feed keys to
the guest via the UART. Mouse events go to the EmulatorPkg GOP pointer (relative
motion). Drop `.efi` files anywhere and they land on the virtual disk (not as
firmware); run them from the shell as `fs0:\name.efi`.

Tabs: **FV / files** (volume/FFS/section tree of the loaded FD), **Modules**
(loaded PEIMs/DXE drivers with base/entry points, PPIs and captured EFI
protocols), **Disk** (see below), **Registers** (+ disassembly around RIP),
**Memory** (hex dump), **Engine log**, **Notes**.

## Architecture

| File | Purpose |
|------|---------|
| `index.html` | UI: header controls, GOP/serial panes, tabs, drag-drop FD |
| `js/app.js` | main-thread UI layer: Worker backend (or inline fallback for `file://`), tabs, keyboard/mouse routing, NV snapshots |
| `js/emu-worker.js` | Web Worker: runs the engine, posts serial/log/stats/boot events |
| `serve.js` | static server for http runs (Workers need http; also serves `/fd/…`) |
| `js/nv.js` | FD NV area (0xC80000..0xCA0000) ⇄ localStorage — EmulatorPkg variables survive reloads |
| `js/fv.js` | FD parser: FV headers, FFS files, sections, Tiano/LZMA/guided decompression (tree + inspection) |
| `js/pe.js` | PE32/PE32+/TE parser: headers, relocations, image loading |
| `js/memory.js` | sparse guest memory (4K pages), readU8/32/64, region mapping, code-invalidate hooks |
| `js/x86.js` | X86_64 interpreter (subset + SSE2, CR/DR/MSR, IN/OUT, host calls) |
| `js/jit.js` | JIT for straight-line basic blocks layered on the interpreter |
| `js/pei.js` | EmulatorPkg engine: SEC/PEI/DXE loaders, PPI/protocol services, EMU_THUNK, GOP/BlockIo/host-FS thunk devices, decompression accelerator |
| `js/ovmf.js` | OVMF engine: QEMU i440FX platform (fw_cfg+DMA, PCI, APIC, timers, CPUID/MSR), virtio attach |
| `js/vga.js` | QEMU std PCI VGA (1234:1111): BAR0 16 MB LFB *in guest RAM*, BAR2 MMIO, Bochs DISPI |
| `js/virtio.js` | virtio-blk host emulation (legacy PCI 0.9.5, 1AF4:1001 rev 0) |
| `js/vdisk.js` | the single virtual-disk owner (FAT32 volume or raw image), shared by Worker and inline modes |
| `js/fat.js` | FAT32 image builder/reader (MBR + LFN), host-side file insert/read/remove |
| `js/hostfs.js` | in-memory file tree for the EmulatorPkg EFI_SIMPLE_FILE_SYSTEM thunk |
| `js/gop.js` | EmuGopHost: GOP-like graphics host for EmulatorPkg |
| `js/term.js` | compact ANSI/VT100 terminal (OVMF serial console) |
| `js/modules.js` | ModuleMonitor: module/protocol map from EDK2 serial strings + BootServices call probes |
| `js/disasm.js` | disassembler for the Registers tab |
| `js/tiano.js`, `js/lzma.js` | Tiano and LZMA decoders (also used by the accelerator) |
| `js/guids*.js`, `js/constants-data.js` | GUID/constant lookup tables for symbolisation |
| `build-single.js` | single-file bundler (scripts inline, FD → zlib+base64, auto-start) |
| `tools/` | dev scripts: `make-fd.js`, `test-*.js`, `dbg-*.js`, generators |

## Guest memory maps

EmulatorPkg (`FV_RECOVERY.fd`, 0xCA0000 = FVRECOVERY.Fv 0xC80000 + NV 0x20000):

| Address | What |
|---------|------|
| `0x00000000` – 64 MB | RAM0 (SEC/PEI stack/heap, low memory) |
| `0x1013000000` | EMU_MAGIC_PAGE (WinHost "magic page") |
| `0x102000000` | whole FD (0xCA0000), SEC XIP = `0x102003064` |
| `0x104000000` | TEMP_RAM (DxeIpl, DXEFV decompression) |
| `0x3ECE000` | DXE CORE (loaded by DxeIpl at a deterministic base) |
| `0x20000000` / `0x24000000` | host malloc/valloc arenas (bump allocators in guest memory) |
| `0x30000000` | EMU_THUNK_PPI.PersistentMemory (64 MB) |
| `0xC80000` (in FD) | NV: variables, eventlog, FTW working/spare |

OVMF (`OVMF.fd`, QEMU i440FX):

| Address | What |
|---------|------|
| `0x00000000` – `0x08000000` | 128 MB RAM (sparse) |
| `0xFFC00000` | FD copy (4 MB), flash behaves like RAM → OVMF picks EmuVariableFvb (RAM variables) |
| `0xFFFCC000` | SECFV base; boot = jump straight to SEC `_ModuleEntryPoint`, RBP = SECFV base (ResetVector is not run) |

CPU: 64-bit long mode, paging off (identity-flat). EFIAPI = Microsoft x64 ABI.

## What the host emulates (and nothing more)

EmulatorPkg engine:

* **IN/OUT**: `0x3F8` UART 16550 → console, `0x80` POST code.
* **EMU_THUNK_PPI / EMU_THUNK_PROTOCOL**: firmware volume device (the FD),
  PersistentMemory, thunk calls — the job WinHost's native layer does.
* **GOP device** (`js/gop.js`) → the screen canvas + relative mouse pointer.
* **BlockIo device** — `EFI_BLOCK_IO` backed by the virtual disk image (like
  WinHost's `WinBlockIo.c`); **and** a separate **host file system thunk**
  (`EFI_SIMPLE_FILE_SYSTEM`, modelled on `WinFileSystem.c`, `js/hostfs.js`).
  So EmulatorPkg guests see two file systems.
* **Reset2** PPI/protocol — stop with a reason; host malloc/valloc as bump arenas.

OVMF engine (a QEMU-machine subset): fw_cfg selector/FIFO `0x510/0x511` + DMA
`0x514/0x518` (big-endian `FW_CFG_DMA_ACCESS`), items incl. `etc/e820` matching
real `qemu -M pc -m 128`; 16550 COM1 (`0x3F8`, RX queue fed by the terminal);
8042 PS/2 (minimum); CMOS `0x70/0x71`; PIC `0x20/0xA1` (tolerated); PCI
CF8/CFC (`00:00.0` 8086:1237, `00:01.0` 8086:7110, `00:01.3` 8086:7113 PM with
PM timer `0xB008` @ 3.579545 MHz, `00:02.0` 1234:1111 std VGA,
`00:03.0` 1AF4:1001 virtio-blk); Local APIC MMIO `0xFEE00000` (timer interrupts
with real IDT frames, `IRET` supported); CPUID/MSR as qemu64-lite. Timing is
instruction-based (counter ≈ 100 MHz equivalent), HLT fast-forwards to the next
timer tick. OVMF NV variables are **RAM-only** (not persisted across Reset).

Everything else — PEI_CORE, DXE_CORE, all PEIMs and DXE drivers — runs the
firmware's own path: decompression by the FD's decoder (or the host accelerator
below), relocations by the guest loader, execution by the interpreter.

## Virtual disk (Disk tab)

One virtual disk (`js/vdisk.js`) serves both engines and both backends:

* **FAT32 volume** (default): MBR (LBA0) + one 0x0C (FAT32/LFN) partition at LBA
  2048, built host-side by `js/fat.js`. The geometry and format are verified
  against the EDK2 sources (`PartitionDxe/Mbr.c`, `FatPkg/Init.c`). File names
  follow EDK2 naming rules: lossless 8.3 names get a single short entry with a
  case flag; mixed case / over-long / occupied names get LFN entries with a
  generated `STEM~N` short name.
* **Raw image**: dropping a `.iso`/`.img`/`.ima` overrides the FAT with the
  opaque image, block for block. OVMF can mount UDF (UdfDxe); neither firmware
  has an ISO 9660 driver, so a plain ISO stays a raw disk.
* The guest mounts the volume **itself**: OVMF via virtio-blk
  (`PciBusDxe → VirtioPciDeviceDxe → VirtioBlkDxe → BlockIo → DiskIo →
  PartitionDxe → FatPkg`), FV_RECOVERY via the EmuBlockIo thunk. The host edits
  files directly in the same buffer, so guest writes (e.g. `NvVars`,
  `echo x > fs0:\f.txt`) show up in the tab immediately, and inserts show up in
  `fs0:`.
* A **read-only** checkbox makes guest writes fail with `EFI_WRITE_PROTECTED`.
  "Download image" saves the current image; "Clear disk" resets it.
* Media/partition state is built while the firmware loads, so disk changes take
  effect on **Start/Reset**. In the OVMF shell use `ls -b`; `FS0:` is
  `PciRoot(0x0)/Pci(0x3,0x0)/HD(1,MBR,0x454D5501)`.

## Speed: JIT and `fastDecompress`

* **JIT** (`js/jit.js`, on by default) translates straight-line basic blocks into
  JS functions built from the *same* `Cpu` helper calls as the interpreter, so
  semantics match by construction; anything exotic (SSE, x87, string ops, div…)
  falls back to the interpreter mid-block, and page-write hooks invalidate
  translated blocks. Measured in Node (desktop, JIT on): **OVMF ≈ 45 M
  instr/s**, **FV_RECOVERY ≈ 4 M instr/s** (the RECOVERY engine spends a lot of
  time inside guest decompression, see below).
* **`fastDecompress`** (EmulatorPkg engine only, on by default): the guest's
  Tiano/LZMA loops are honest but slow (~15M instructions per DXE driver). The
  accelerator hooks `UefiTianoDecompress` / `LzmaUefiDecompress` by address after
  DXE CORE is entered (the prologue bytes are checked first — on mismatch the
  hook is not installed and the guest decoder runs), and runs the equivalent host
  decoders from `js/tiano.js` / `js/lzma.js`. Modules are still loaded and
  executed **only from the FD**; only the decoder is substituted. Pass
  `fastDecompress: false` (or untick "Fast decompression") for a fully-guest run.

Reference timings (OVMF, Node): "Press any key" ≈ 686M instructions, UiApp menu
≈ 708M, EFI Shell prompt ≈ 1.0G, `ls` on the FAT volume ≈ 1.26G. A full boot to
shell is minutes-scale; keep interactive runs budgeted and long runs in the
background with a report file.

## Tests

* `node BrowserUefiEmulator/tools/test-x86.js` — interpreter (OK/FAIL table).
* `node BrowserUefiEmulator/tools/test-fv.js`, `test-pe.js` — FD/PE parsers.
* `node BrowserUefiEmulator/tools/test-pei.js` — SEC/PEI smoke run on a real FD.
* `node temp/dxeint3.js temp/fd/FV_RECOVERY.fd [budget]` — headless DXE run.

Additional end-to-end harnesses live in `temp/` (untracked scratch): OVMF boot +
virtio disk, BlockIo-on-RECOVERY, FAT32 builder, virtio-blk protocol, an
aggregate gate runner. They mirror what the UI exercises.

## Comparison with the reference

* The real `Build/EmulatorX64/DEBUG_VS2019/X64/WinHost.exe` writes its serial to
  stderr — PEIM/PEI/DXE module order and strings can be diffed 1:1
  (e.g. `temp/winhost_ref.txt`).
* For the OVMF engine, QEMU sources (`other/qemu`, a local clone) are the
  behavioural reference for fw_cfg, the i440FX PCI layout, std VGA and virtio;
  the EDK2 package sources are the authority for guest-visible formats;
  felixcloutier.com/x86 for instruction semantics.

## Known limitations

* OVMF NV variables are RAM-only (no pflash emulation) — they do not survive
  Reset. EmulatorPkg NV persists via localStorage (the NV checkbox).
* Keyboard reaches OVMF through the UART console (TerminalDxe); mouse (relative
  pointer) is delivered to the EmulatorPkg GOP only.
* The single-file build emulates on the main thread (~2× slower than Worker mode).
* Instruction-subset interpreter: rare encodings may still hit an unsupported
  opcode — the engine stops with an explicit `UnsupportedOpcode` report instead
  of guessing.

---

*Русская версия (устаревшая, без OVMF/Disk): [README.ru.md](README.ru.md).*
