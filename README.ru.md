> **Note:** the up-to-date, full documentation is the English
> [README.md](README.md). This Russian version is kept as-is and does not cover
> OVMF, the virtual disk (virtio-blk/EmuBlockIo), VGA or the JIT.

# BrowserUefiEmulator — браузерный эквивалент EmulatorPkg/WinHost

Полный эмулятор прошивки EDK2 **EmulatorPkg (X64)** в чистом HTML/JS: берёт
настоящий образ `FV_RECOVERY.fd`, разбирает его на уровне прошивки (FV → FFS →
секции → PE/TE, Tiano/LZMA) и **исполняет реальный X86_64-код модулей из FD**
(SEC → PEI_CORE → PEIM'ы → DXE IPL → DXE CORE → DXE-драйверы) в собственном
интерпретаторе. Никаких Windows DLL от WinHost — весь код модулей берётся
только из FD; на стороне хоста эмулируются лишь «железо» (память, IN/OUT,
серийный порт) и тонкий слой EMU_THUNK PPI/PROTOTOCOL.

![UEFI Shell внутри эмулятора](docs/efishell.png)

*`FV_RECOVERY.fd` загружается сразу в настоящий EDK II **UEFI Shell** — приложение
`Shell.efi` из FD в эмулированном текстовом GOP-консоли (GraphicsConsoleDxe), без
какой-либо GUI-оболочки на стороне хоста. GOP 800×600 на канвасе, ниже — serial.*

## Быстрый старт

1. Собрать прошивку как обычно (`build -a X64 -t VS2019 EmulatorPkg/EmulatorPkg.dsc`).
2. Восстановить «чистый» FD (WinHost патчит рабочий образ на месте):
   `node BrowserUefiEmulator/tools/make-fd.js .` → `temp/fd/FV_RECOVERY.fd`
   (или взять свежий `Build/EmulatorX64/DEBUG_VS2019/FV/FV_RECOVERY.fd`
   сразу после сборки).
3. Запуск (два варианта):
   * **рекомендуется — через http (эмуляция в Web Worker):**
     `node BrowserUefiEmulator/serve.js` → открыть <http://127.0.0.1:8080/>.
     Эмуляция крутится в worker-потоке (`js/emu-worker.js`), UI не тормозит;
     FD можно подтянуть по адресу `/fd/FV_RECOVERY.fd` (перетаскиванием/выбором).
   * или просто открыть `BrowserUefiEmulator/index.html` (`file://`) — Worker там
     запрещён политикой источника, движок работает в основном потоке
     (интерфейс остаётся отзывчивым за счёт чанков ~50 мс, но медленнее).
   Перетащить файл FD на окно, нажать «▶ Старт».

Без браузера (Node, для разработки/диагностики): см. `temp/dxeint3.js` —
`node temp\dxeint3.js temp\fd\FV_RECOVERY.fd [бюджет_инструкций] [отчёт]`.

## Единый файл (один HTML, всё включено)

```
node BrowserUefiEmulator/build-single.js [--fd <образ>] [--name <имя>] [--out <путь>]
```

Собирает `BrowserUefiEmulator/dist/edk2-emu.html` (~3.4 МБ): все скрипты встроены прямо в
страницу, а `FV_RECOVERY.fd` прижат zlib (12.9 MiB → 2.0 MiB, 15.8%) и вложен как
base64 (`<script id="builtinfd">`). Файл копируется куда угодно и открывается
двойным щелчком — обращений наружу у страницы нет (проверяется: единственный
запрос сети это сам HTML).

* Пока свой `.fd` не выбран, страница разворачивает встроенный образ
  (`DecompressionStream('deflate')`) и **запускает его сама**. Выбор своего FD
  (кнопка «Open firmware .fd…» или перетаскивание) вытесняет встроенный; вернуть
  его — перегрузка страницы. Виртуальный диск и NV-слепок при этом не теряются.
* Единый файл всегда эмулирует в основном потоке (`window.__EMU_SINGLE__`):
  Worker — это отдельный `js/emu-worker.js`, а blob-воркер из `file://` браузеры
  блокируют. Для worker-скорости (~2×) используйте `serve.js` + `index.html`.
* `--fd` позволяет вшить другой образ (например `--fd ../Build/OvmfX64/DEBUG_VS2019/FV/OVMF.fd`).

## Архитектура

| Файл | Назначение |
|------|-----------|
| `index.html` | UI: вкладки Консоль / FV / Регистры / Память / Лог, drag-drop FD, POST-код, фаза, скорость |
| `js/app.js` | UI-слой главного потока: бэкенд Worker (или inline-fallback для `file://`), вкладки, NV-слепки |
| `js/emu-worker.js` | Web Worker: движок крутится здесь, события serial/log/stats postMessage'ом (риcовать и эмулировать — параллельно) |
| `serve.js` | статический сервер для http-запуска (Worker требует http; раздаёт и `/fd/FV_RECOVERY.fd`) |
| `js/nv.js` | NV-область FD (0xC80000..0xCA0000) ⇄ localStorage — переменные переживают перезагрузку |
| `js/fv.js` | парсер FD: FV-заголовки, FFS-файлы, секции, Tiano/LZMA/guided-распаковка (для дерева и инспекции) |
| `js/pe.js` | парсер PE32/PE32+/TE: заголовки, релокации, образы в память |
| `js/memory.js` | разреженная память гостя (страницы 4K), readU8/32/64, прокидка регионов |
| `js/x86.js` | интерпретатор X86_64 (подмножество + SSE2, CR/DR/MSR, IN/OUT, hostCalls) |
| `js/tiano.js` | декодер Tiano (EFI_COMPRESS_ALGO, PI std mPBit=4 / Tiano mPBit=5) |
| `js/lzma.js` | декодер LZMA (+ LZMA-F86 guided) |
| `js/pei.js` | движок фазы SEC/PEI/DXE: загрузчики гостя, PPI/protocol-сервисы, EMU_THUNK, ускоритель распаковки |
| `js/guids*.js`, `js/constants-data.js` | справочники GUID/констант для символизации |
| `build-single.js` | сборка ОДНОГО self-contained HTML (`dist/edk2-emu.html`): скрипты внутрь, FD → zlib+base64, автозапуск встроенной прошивки |

## Карта памяти гостя

| Адрес | Что |
|-------|-----|
| `0x00000000` – 64MB | RAM0 (стек/куча SEC/PEI, low memory) |
| `0x1013000000` | EMU_MAGIC_PAGE (эмуляторная «магия» WinHost) |
| `0x102000000` | FD целиком (0xCA0000), SEC XIP = `0x102003064` |
| `0x104000000` | TEMP_RAM (DxeIpl, разархив DXEFV) |
| `0x3ECE000` | DXE CORE (грузится DxeIpl, base выделен детерминированно) |
| `0x20000000` / `0x24000000` | арены host malloc/valloc (эмулируются bump-аллокатором в памяти гостя) |
| `0x30000000` | EMU_THUNK_PPI.PersistentMemory (64MB) |
| `0xC80000` (в FD) | NV: переменные, eventlog, FTW working/spare |

Режим CPU: 64-битный long mode, paging off, identity-flat (как в Dsc:
`PcdDxeIplSwitchToLongMode|FALSE`). EFIAPI = Microsoft x64 ABI.

## Что эмулируется на хосте (минимум)

* **IN/OUT**: `0x3F8` — UART 16550 → консоль (целыми строками), `0x80` — POST-код.
* **EMU_THUNK_PPI / EMU_THUNK_PROTOCOL**: firmware devices (FD как FV),
  PersistentMemory, thunk-вызовы (то, что в WinHost делает native-слой).
  Реальных устройств хоста (окно/клавиатура/диск) нет — это «прошивка без железа».
* **Reset2 PPI/Protocol** — остановка с причиной.
* Память/аллокации host-Malloc/Valloc — bump-арены в памяти гостя.

Всё остальное — PEI_CORE, DXE_CORE, PEIM'ы и DXE-драйверы — исполняется
нативным для прошивки путём: распаковка декодером из FD-кода (или host-ускорителем,
см. ниже), релокации загрузчиком гостя, передача управления интерпретатору.

## Ускоритель распаковки (`fastDecompress`)

Гостевой Tiano/LZMA (код DxeCore из FD) честный, но медленный: ~15M инструкций
на драйвер при ~350k инстр/с в Node. Флаг `fastDecompress` (по умолчанию включён):
после входа в DXE CORE его функции `UefiTianoDecompress` и `LzmaUefiDecompress`
перехватываются точечно (hostCall по адресу, байты пролога проверяются — при
несовпадении перехват не ставится и распаковка идёт кодом гостя) и выполняются
эквивалентными host-реализациями `js/tiano.js` / `js/lzma.js`. Модули при этом
по-прежнему грузятся и исполняются **только из FD**; заменяется лишь декодер.
`fastDecompress:false` — полностью гостевая распаковка.

## Тесты

* `node BrowserUefiEmulator/tools/test-x86.js` — интерпретатор (OK/FAIL-таблица).
* `node BrowserUefiEmulator/tools/test-fv.js`, `test-pe.js` — парсеры FD/PE.
* `node BrowserUefiEmulator/tools/test-pei.js` — smoke SEC/PEI на реальном FD.

Ориентир производительности: полная загрузка DXE до Shell требует сотен
миллионов инструкций — интерактивные прогоны держите в бюджете ≤ 50–100M,
длинные прогоны делайте в фоне с отчётом в файл.

## Сравнение с эталоном

Настоящий `Build/EmulatorX64/DEBUG_VS2019/X64/WinHost.exe` пишет свой serial в
stderr — порядок PEIM/PEI/DXE-модулей и строки serial можно сверять 1:1
(например `temp/winhost_ref.txt`).
