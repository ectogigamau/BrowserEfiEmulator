# Firmware images & release package notes

This folder is a self-contained snapshot of **BrowserUefiEmulator** — an x86_64
firmware emulator (interpreter + JIT) that boots real EDK II firmware in a
browser. Everything needed to run it is here; no EDK II build tree required.

## Package contents

| Path                    | What it is                                                        |
| ----------------------- | ----------------------------------------------------------------- |
| `dist/edk2-emu.html`    | Single-file build (~3.4 MB): all scripts + `FV_RECOVERY.fd` embedded (deflate). **Double-click to run** — works from `file://`, no server. |
| `index.html`, `js/`     | Multi-file build (Web Workers; run it over `http://`).             |
| `fd/FV_RECOVERY.fd`     | 12.6 MiB EmulatorPkg recovery firmware (built by `tools/make-fd.js`). |
| `fd/OVMF.fd`            | 4 MiB OVMF (QEMU/OVMF firmware; boots via the same engine over virtio-blk). |
| `serve.js`              | Tiny static server for the multi-file build (no dependencies).    |
| `build-single.js`       | Rebuilds the single-file HTML from sources (`node build-single.js`). |
| `tools/`                | Node test harnesses (`test-x86.js`, `test-fv.js`, `test-pe.js`, `make-fd.js`). |
| `README.md` / `README.ru.md` | Full documentation (English / Russian).                        |
| `LICENSE`               | BSD-2-Clause-Patent (EDK II license, same as the emulator code).  |

## Quick start

1. **Zero-setup**: open `dist/edk2-emu.html` directly in a browser
   (double-click). The firmware is embedded; drop `.img`/`.iso`/`.efi` files
   onto the page to give the guest a disk.
2. **Multi-file** (needed for Web Worker mode): from this folder run

   ```
   node serve.js            # -> http://127.0.0.1:8080/
   ```

   The server resolves `/fd/FV_RECOVERY.fd` and `/fd/OVMF.fd` from the `fd/`
   folder next to `serve.js` first, and falls back to an EDK II build tree
   (`../temp/fd`, `../Build/OvmfX64/...`) if present.

## Replacing the firmware

Any `.fd`/`.rom` EDK II firmware image can be dropped onto the page or selected
in the Firmware panel. Two well-tested images:

* `FV_RECOVERY.fd` — rebuild from an EDK II source tree with
  `node tools/make-fd.js` (uses `Build/EmulatorPkg/.../FV_RECOVERY` modules).
* `OVMF.fd` — rebuild with the usual OvmfPkg build
  (`build -p OvmfPkg/OvmfPkgX64.dsc ...`).

Note: OVMF debug verbosity depends on how it was built
(`DEBUG_PRINT_ERROR_LEVEL`); low-verbosity builds print almost nothing on the
emulated serial console — boot itself still works.

## Files (virtual disk)

The FAT32 volume is built by the emulator itself; drop files onto the page and
they appear on `fs0:` inside the guest. A drop of a `.efi` file boots it
directly on the recovery firmware. Disk changes take effect on
Start/Reset. Details in `README.md`.
