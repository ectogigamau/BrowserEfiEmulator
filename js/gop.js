/* js/gop.js — хост-side устройство «экран» (GOP) для браузерного эмулятора.
 *
 * Гость (реальный код из FD: EmuBusDriverDxe + EmuGopDxe + ConSplitter +
 * GraphicsConsole) видит его как EMU_IO_THUNK_PROTOCOL с GUID окна
 * (gEmuGraphicsWindowProtocolGuid) и EMU_GRAPHICS_WINDOW_PROTOCOL (таблица
 * функций). Пиксельный буфер живёт здесь — у GOP PixelFormat=PixelBltOnly,
 * как в WinHost.exe (окно Windows получает Blt-вызывs).
 *
 * Семантика — EmulatorPkg/Win/Host/WinGopScreen.c, WinGopInput.c,
 * Library/ThunkProtocolList.c, EmbeddedPkg FrameBufferBltLib:
 *  - Blt: 4 операции EFI_GRAPHICS_OUTPUT_BLT_OPERATION, Delta в пикселях,
 *    Delta=0 => Width; клиппинг по кадру; VideoToVideo через темп-буфер.
 *  - Клавиатура: кольцевая очередь 256 EFI_KEY_DATA (GOP_QUEUE_FIXED);
 *    CheckKey=!empty; GetKey=pop, «частичные» (скан=юз=0) подавляются без
 *    EFI_KEY_STATE_EXPOSED (IsPartialKeySupport).
 *  - Мышь: FIFO очередь событий (аналог очереди сообщений окна WinHost);
 *    GetPointerState снимает первое событие. Одиночный аккумулятор терял
 *    короткие клики: press+release между двумя чтениями гостя.
 */
(function (global) {
  'use strict';

  const MAX_Q = 256;                                   // Gop.h: MAX_Q

  /* EFI_GRAPHICS_OUTPUT_BLT_OPERATION (MdePkg/Include/Protocol/GraphicsOutput.h) */
  const OP_VIDEO_FILL = 0, OP_VIDEO_TO_BUFFER = 1, OP_BUFFER_TO_VIDEO = 2, OP_VIDEO_TO_VIDEO = 3;

  /* EFI_KEY_TOGGLE_STATE (u8) / EFI_KEY_STATE.KeyShiftState (u32) —
   * MdePkg/Include/Protocol/SimpleTextInEx.h:110-114 + SimpleTextIn.h */
  const TOGGLE_SCROLL = 0x01, TOGGLE_NUM = 0x02, TOGGLE_CAPS = 0x04,
        KEY_STATE_EXPOSED = 0x40, TOGGLE_STATE_VALID = 0x80,
        SHIFT_STATE_VALID = 0x80000000;

  const SUCCESS = 0n, INVALID_PARAMETER = 0x8000000000000002n, NOT_READY = 0x8000000000000006n;

  class EmuGopHost {
    constructor(opts = {}) {
      this.log = opts.log || (() => {});
      /* режим по умолчанию — mGopModeData[0] = 800x600 (GopScreen.c:23) */
      this.width = 800; this.height = 600;
      this.fb = new Uint32Array(this.width * this.height);  // пиксель = 0x00RRGGBB (LE: B,G,R,Res)
      this.dirty = true;
      this.bltCount = 0;
      this.onMode = null;                                // (w,h) => {} — смена размера окна

      /* клавиатура — GOP_QUEUE_FIXED (Front/Rear, кольцо MAX_Q) */
      this.q = new Array(MAX_Q); this.qFront = 0; this.qRear = 0;
      this.partialKey = false;                           // EFI_KEY_STATE_EXPOSED задан гостем
      this.shiftState = SHIFT_STATE_VALID;
      this.toggleState = TOGGLE_STATE_VALID;            // InitializeKeyState (WinGopInput.c:174)

      /* мышь — FIFO событий; уровень кнопок фиксируется на момент события.
       * WinHost здесь имеет очередь сообщений окна, поэтому короткие
       * нажатия (down+up между чтениями гостя) к нему никогда не пропадают. */
      this.pq = [];                                      // {dx,dy,dz,btn,left,right}
      this.pLeft = false; this.pRight = false;

      /* RegisterKeyNotify: указатели колбэков гостя. MakeCallback вызывает
       * движок между чанками (WinGopInput.c:282-283: AddQ, затем MakeCallback).
       * BreakCallback WinHost не вызывает никогда. */
      this.makeCb = 0; this.breakCb = 0; this.cbCtx = 0;
      this.notifyQ = [];                               // клавиши, ждущие MakeCallback (max 32)
    }

    /* ---------- EMU_GRAPHICS_WINDOWS_SIZE (WinNtWndSize) ---------- */
    setSize(w, h) {
      w = Math.max(1, Math.trunc(w) || 1); h = Math.max(1, Math.trunc(h) || 1);
      if (w !== this.width || h !== this.height || this.fb.length !== w * h) {
        this.width = w; this.height = h;
        this.fb = new Uint32Array(w * h);                // чёрный экран
      }
      this.dirty = true;
      if (this.onMode) this.onMode(w, h);
      return SUCCESS;
    }

    /* ---------- EFI Blt-движок (семантика FrameBufferBltLib) ---------- */
    /* mem — память гостя (readU32/readBytes/writeBytes). Возвращает EFI-статус.
     * Delta — БАЙТОВЫЙ stride строк BltBuffer (EmuGopBlt уже конвертирует 0 в
     * Width*sizeof(PIXEL), GopScreen.c:211-213; WinHost передаёт его как есть
     * в FrameBufferBlt — WinGopScreen.c:410-420). */
    blt(mem, bufAddr, op, sx, sy, dx, dy, w, h, delta) {
      w = Math.trunc(w); h = Math.trunc(h);
      if (op !== OP_VIDEO_FILL && op !== OP_VIDEO_TO_BUFFER &&
          op !== OP_BUFFER_TO_VIDEO && op !== OP_VIDEO_TO_VIDEO) return INVALID_PARAMETER;
      if (w <= 0 || h <= 0) return SUCCESS;
      if (op === OP_BUFFER_TO_VIDEO || op === OP_VIDEO_TO_BUFFER) {
        delta = Math.trunc(delta);
        if (delta < w * 4) delta = w * 4;                // байтовый stride не может быть меньше строки
        if (!bufAddr) return INVALID_PARAMETER;
      }
      const W = this.width, H = this.height, fb = this.fb;
      sx = Math.trunc(sx); sy = Math.trunc(sy); dx = Math.trunc(dx); dy = Math.trunc(dy);

      /* для операций с назначением НА ЭКРАНЕ — прямоугольник назначения,
       * обрезанный по кадру (VideoToBuffer — не тут: там приёмник буфер) */
      let x0 = Math.max(0, dx), y0 = Math.max(0, dy);
      let x1 = Math.min(W, dx + w), y1 = Math.min(H, dy + h);
      if (op !== OP_VIDEO_TO_BUFFER && (x1 <= x0 || y1 <= y0)) return SUCCESS;
      const nx = x1 - x0, ny = y1 - y0;

      /* смещение источника из-за клиппинга назначения: пиксель (X,Y) кадра
       * берётся из источника (sx + X - dx, sy + Y - dy) — как FrameBufferBltLib */
      const offX = x0 - dx, offY = y0 - dy;

      switch (op) {
        case OP_VIDEO_FILL: {
          const c = mem.readU32(bufAddr) & 0x00FFFFFF;
          for (let y = 0; y < ny; y++) {
            const row = (y0 + y) * W + x0;
            fb.fill(c, row, row + nx);
          }
          break;
        }
        case OP_BUFFER_TO_VIDEO: {
          const sxc = sx + offX, sy0 = sy + offY;
          for (let y = 0; y < ny; y++) {
            const src = mem.readBytes(bufAddr + (sy0 + y) * delta + sxc * 4, nx * 4);
            fb.set(new Uint32Array(src.buffer, src.byteOffset, nx), (y0 + y) * W + x0);
          }
          break;
        }
        case OP_VIDEO_TO_BUFFER: {
          /* приёмник — BltBuffer с байтовым шагом delta, координаты (dx,dy) —
           * ВНУТРИ буфера; источник — кадр в (sx,sy), кадрируется по кадру
           * (FrameBufferBltLib.c:412-445) */
          const vx0 = Math.max(0, sx), vy0 = Math.max(0, sy);
          const vx1 = Math.min(W, sx + w), vy1 = Math.min(H, sy + h);
          if (vx1 <= vx0 || vy1 <= vy0) return SUCCESS;
          const cw = vx1 - vx0;
          for (let y = vy0; y < vy1; y++) {
            const bytes = new Uint8Array(fb.buffer, (y * W + vx0) * 4, cw * 4);
            mem.writeBytes(bufAddr + (y - sy + dy) * delta + (vx0 - sx + dx) * 4,
              bytes, 0, cw * 4);
          }
          break;
        }
        case OP_VIDEO_TO_VIDEO: {
          /* прямоугольник источника тоже обрезается по кадру; темп — из-за
           * возможного перекрытия источника и приёмника */
          const sxc = sx + offX, sy0 = sy + offY;
          const cx0 = Math.max(0, sxc) - sxc;
          const cw = Math.min(nx - cx0, W - (sxc + cx0));
          const cy0 = Math.max(0, sy0) - sy0;
          const ch = Math.min(ny - cy0, H - (sy0 + cy0));
          if (cw <= 0 || ch <= 0) break;
          if (!this._tmp || this._tmp.length < cw * ch) this._tmp = new Uint32Array(cw * ch);
          const tmp = this._tmp;
          for (let y = 0; y < ch; y++)
            tmp.set(fb.subarray((sy0 + cy0 + y) * W + sxc + cx0,
                                (sy0 + cy0 + y) * W + sxc + cx0 + cw), y * cw);
          for (let y = 0; y < ch; y++)
            fb.set(tmp.subarray(y * cw, y * cw + cw), (y0 + cy0 + y) * W + x0 + cx0);
          break;
        }
      }
      this.dirty = true;
      this.bltCount++;
      return SUCCESS;
    }

    /* ---------- снимок кадра в RGBA для canvas (только если есть изменения) ---------- */
    takeSnapshot(force) {
      if (!this.dirty && !force) return null;
      this.dirty = false;
      const n = this.width * this.height;
      const out = new Uint8ClampedArray(n * 4);
      const o32 = new Uint32Array(out.buffer);
      const fb = this.fb;
      /* FB пиксель 0x00RRGGBB -> RGBA-байты (LE word = A<<24|R<<16|G<<8|B) */
      for (let i = 0; i < n; i++) {
        const p = fb[i];
        o32[i] = ((p & 0xFF) << 16) | (p & 0xFF00) | ((p >>> 16) & 0xFF) | 0xFF000000;
      }
      return { w: this.width, h: this.height, buf: out };
    }

    /* ---------- клавиатура ---------- */
    pushKey(scan, unicode, shiftState, toggleState) {
      const next = (this.qRear + 1) % MAX_Q;
      if (next === this.qFront) this.qFront = (this.qFront + 1) % MAX_Q;  // переполнение: старше вылетает
      const k = {
        scan: scan & 0xFFFF, unicode: unicode & 0xFFFF,
        shift: (shiftState >>> 0) | SHIFT_STATE_VALID,
        toggle: ((toggleState >>> 0) | TOGGLE_STATE_VALID) & 0xFF   // EFI_KEY_TOGGLE_STATE = u8
      };
      this.q[this.qRear] = k;
      this.qRear = next;
      // WinGopInput.c:281-284 — после AddQ следует MakeRegisterdKeyCallback;
      // сам вызов выполняет движок (pumpCallbacks) между чанками, как поток WinHost.
      if (this.makeCb) {
        this.notifyQ.push(k);
        if (this.notifyQ.length > 32) this.notifyQ.shift();
      }
      return SUCCESS;
    }
    checkKey() { return this.qFront === this.qRear ? NOT_READY : SUCCESS; }
    /* pop + фильтр GopPrivateDeleteQ: пустой KEY_DATA без partial-режима НЕ
     * возвращается (но из очереди уже изъят). Ключ-модификатор так и гаснет. */
    popKeyFiltered() {
      if (this.qFront === this.qRear) return null;
      const k = this.q[this.qFront];
      this.q[this.qFront] = undefined;
      this.qFront = (this.qFront + 1) % MAX_Q;
      if (k.scan === 0 && k.unicode === 0 && !this.partialKey) return null;
      return k;
    }
    /* KeySetState(IN EFI_KEY_TOGGLE_STATE *KeyToggleState): u8 с битами
     * VALID/EXPOSED/SCROLL/NUM/CAPS. WinNtWndKeySetState (WinGopInput.c:361-392):
     * сначала сброс замков и partial, затем применение принятых битов. */
    keySetState(bits) {
      bits = (bits >>> 0) & 0xFF;
      this.partialKey = !!(bits & KEY_STATE_EXPOSED);
      this.toggleState = bits;
      return SUCCESS;
    }
    registerKeyNotify(makeCb, breakCb, ctx) {
      this.makeCb = makeCb; this.breakCb = breakCb; this.cbCtx = ctx;
      return SUCCESS;
    }

    /* ---------- мышь ---------- */
    pushPointer(dx, dy, dz, hasLeft, left, hasRight, right) {
      dx = Math.trunc(dx) || 0; dy = Math.trunc(dy) || 0; dz = Math.trunc(dz) || 0;
      if (hasLeft) this.pLeft = !!left;
      if (hasRight) this.pRight = !!right;
      const btn = hasLeft || hasRight;
      if (!dx && !dy && !dz && !btn) return;
      const tail = this.pq.length ? this.pq[this.pq.length - 1] : null;
      if (tail && !btn && !tail.btn) {
        tail.dx += dx; tail.dy += dy; tail.dz += dz;     // движения сливаем в хвост
      } else {
        this.pq.push({ dx, dy, dz, btn, left: this.pLeft, right: this.pRight });
        if (this.pq.length > 4096) this.pq.splice(0, 2048);   // гость не читает — режем старое
      }
    }
    checkPointer() { return this.pq.length ? SUCCESS : NOT_READY; }
    getPointerState() {
      const e = this.pq.shift();
      if (!e) return null;
      return { x: e.dx, y: e.dy, z: e.dz, left: e.left, right: e.right };
    }
  }

  const Api = { EmuGopHost, OP_VIDEO_FILL, OP_BUFFER_TO_VIDEO, MAX_Q };
  global.EmuGopHost = EmuGopHost;
  global.Gop = Api;
  if (typeof module !== 'undefined' && module.exports) module.exports = Api;
})(typeof window !== 'undefined' ? window : globalThis);
