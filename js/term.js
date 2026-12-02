/* js/term.js — компактный ANSI/VT100-терминал для последовательовательной консоли OVMF.
 *
 * OVMF не имеет GOP (PCI VGA не эмулируется) — весь вывод идёт в 16550 UART
 * потоком ANSI: управляющие коды TerminalDxe + полноэкранные перерисовки UiApp
 * (ESC[2J, ESC[row;colH, SGR-цвета). Линейная консоль PeiEngine для этого не
 * годится, поэтому здесь экранная сетка 80x25 с прокруткой (scrollback), SGR
 * (яркость/подчёркивание/инверсия/16+256 цветов), позиционным курсором и
 * region-прокруткой (DECSTBM).
 *
 * API:  new Term.Terminal(el, {cols, rows, maxScroll, onLine})
 *       .write(Uint8Array)   — байты latin1 (TerminalDxe конвертирует UCS-2 в ASCII)
 *       .screenText()        — текстовая копия экрана (для автотестов)
 *       .reset()             — полный сброс экрана и состояний
 */
(function (global) {
  'use strict';

  // Палитра CGA/VGA; по умолчанию fg=7 (светло-серый), bg=0 (чёрный).
  const PAL = ['#000000', '#aa0000', '#00aa00', '#aa5500', '#0000aa', '#aa00aa', '#00aaaa', '#aaaaaa',
               '#555555', '#ff5555', '#55ff55', '#ffff55', '#5555ff', '#ff55ff', '#55ffff', '#ffffff'];
  const DEF_FG = 7, DEF_BG = 0;
  // attr: bits 0-3 fg, bits 4-7 bg, bit8 bold, bit9 underline, bit10 inverse
  const BLANK = DEF_FG | (DEF_BG << 4);

  function color256(n) {           // 256-цветный индекс -> ближайший из 16
    n |= 0;
    if (n < 16) return n;
    if (n >= 232) { const g = 8 + (n - 232) * 10; return g < 100 ? 0 : g < 160 ? 8 : g < 220 ? 7 : 15; }
    n -= 16;
    const r = [0, 128, 155, 179, 215, 255][Math.floor(n / 36)],
          g = [0, 128, 155, 179, 215, 255][Math.floor(n / 6) % 6],
          b = [0, 128, 155, 179, 215, 255][n % 6];
    return (r > 127 ? 8 : 0) | (g > 127 ? 4 : 0) | (b > 127 ? 2 : 0) | (r < 60 && g < 60 && b < 60 ? 0 : 1) & 0xf || 7;
  }

  class Terminal {
    constructor(el, opts = {}) {
      this.el = el;
      this.cols = opts.cols || 80;
      this.rows = opts.rows || 25;
      this.maxScroll = opts.maxScroll || 1500;
      this.onLine = opts.onLine || null;
      this.sbWrap = document.createElement('div');
      this.sbWrap.className = 'tsbwrap';
      this.scr = document.createElement('div');
      this.scr.className = 'tscreen';
      el.appendChild(this.sbWrap);
      el.appendChild(this.scr);
      this.sbc = 0;
      this.reset();
    }
    reset() {
      this.ch = []; this.at = [];
      for (let r = 0; r < this.rows; r++) {
        this.ch.push(new Uint16Array(this.cols).fill(0x20));
        this.at.push(new Uint16Array(this.cols).fill(BLANK));
      }
      this.x = 0; this.y = 0; this.attr = BLANK;
      this.sx = 0; this.sy = 0; this.sattr = BLANK;
      this.top = 0; this.bot = this.rows - 1;
      this.wrap = false; this.cursorVis = true;
      this.st = 'g'; this.p = ''; this.priv = false;
      this.render();
    }
    clearScroll() { this.sbWrap.innerHTML = ''; this.sbc = 0; }
    pushScroll(text) {
      const d = document.createElement('div');
      d.className = 'tsb';
      d.textContent = text;
      this.sbWrap.appendChild(d);
      this.sbc++;
      while (this.sbc > this.maxScroll) { this.sbWrap.removeChild(this.sbWrap.firstChild); this.sbc--; }
    }
    rowText(r) {
      const line = String.fromCharCode.apply(null, Array.from(this.ch[r]));
      return line.replace(/\s+$/, '');
    }
    screenText() {
      const out = [];
      for (let r = 0; r < this.rows; r++) out.push(this.rowText(r));
      while (out.length && !out[out.length - 1]) out.pop();
      return out.join('\n');
    }

    /* ------------------------------ ввод байт ------------------------------ */
    write(bytes) {
      for (let i = 0; i < bytes.length; i++) this.step(bytes[i]);
      this.render();
    }
    step(b) {
      if (this.st === 'e') return this.stepEsc(b);
      if (this.st === 'c') return this.stepCsi(b);
      if (this.st === 'o') return this.stepOsc(b);
      switch (b) {
        case 0x1b: this.st = 'e'; this.p = ''; this.priv = false; return;
        case 0x0a: case 0x0b: case 0x0c: this.lf(); return;
        case 0x0d: this.x = 0; this.wrap = false; return;
        case 0x08: if (this.x > 0) this.x--; this.wrap = false; return;
        case 0x09: this.x = Math.min(this.cols - 1, ((this.x >> 3) + 1) << 3); this.wrap = false; return;
        case 0x00: case 0x07: return;                            // NUL, BEL
        default: this.put(b);
      }
    }
    stepEsc(b) {
      this.st = 'g';
      switch (b) {
        case 0x5b: this.st = 'c'; this.p = ''; this.priv = false; return;  // [
        case 0x5d: this.st = 'o'; return;                                  // ] OSC
        case 0x37: this.sx = this.x; this.sy = this.y; this.sattr = this.attr; return;
        case 0x38: this.x = this.sx; this.y = this.sy; this.attr = this.sattr; this.wrap = false; return;
        case 0x63: this.resetScreen(); return;                             // c
        case 0x28: case 0x29: case 0x2a: return;                           //_charset — пропустить следующий байт
        default: return;
      }
    }
    stepOsc(b) {                                                            // OSC до BEL или ESC \
      if (b === 0x07) this.st = 'g';
      else if (b === 0x1b) this.st = 'oesc';
    }
    stepCsi(b) {
      if (b >= 0x30 && b <= 0x39) { this.p += String.fromCharCode(b); return; }
      if (b === 0x3b) { this.p += ';'; return; }
      if (b === 0x3f) { this.priv = true; return; }
      if (b >= 0x40 && b <= 0x7e) { this.st = 'g'; this.csi(String.fromCharCode(b)); return; }
      if (b < 0x20) this.st = 'g';                                          // мусор — прервать
    }
    resetScreen() {
      for (let r = 0; r < this.rows; r++) {
        this.ch[r].fill(0x20); this.at[r].fill(BLANK);
      }
      this.x = 0; this.y = 0; this.attr = BLANK; this.wrap = false;
      this.top = 0; this.bot = this.rows - 1;
    }

    /* ------------------------------ печать ------------------------------ */
    put(code) {
      if (this.wrap) { this.x = 0; this.lf(); this.wrap = false; }
      this.ch[this.y][this.x] = code;
      this.at[this.y][this.x] = this.attr;
      if (this.x === this.cols - 1) this.wrap = true; else this.x++;
    }
    lf() {
      if (this.y === this.bot) {
        if (this.top === 0 && this.onLine !== undefined) { /* scrollback снимает сам dropRow */ }
        this.dropRow(this.top);
        this.ch.splice(this.top, 1); this.at.splice(this.top, 1);
        this.ch.push(new Uint16Array(this.cols).fill(0x20));
        this.at.push(new Uint16Array(this.cols).fill(BLANK));
      } else this.y++;
    }
    dropRow(r) {
      if (this.onLine) this.onLine(this.rowText(r));
      if (r === 0) this.pushScroll(this.rowText(0));
    }
    fillRow(r, from, to) {
      this.ch[r].fill(0x20, from, to);
      const ea = (this.attr & 0xf0) | DEF_FG;         // стирание — фоном текущего атрибута
      this.at[r].fill(ea, from, to);
    }
    insertLines(n) {
      for (let k = 0; k < n; k++) {
        this.ch.splice(this.bot, 1); this.at.splice(this.bot, 1);
        this.ch.splice(this.y, 0, new Uint16Array(this.cols).fill(0x20));
        this.at.splice(this.y, 0, new Uint16Array(this.cols).fill(BLANK));
      }
    }
    deleteLines(n) {
      for (let k = 0; k < n; k++) {
        if (this.top === 0) this.dropRow(this.y);
        this.ch.splice(this.y, 1); this.at.splice(this.y, 1);
        this.ch.push(new Uint16Array(this.cols).fill(0x20));
        this.at.push(new Uint16Array(this.cols).fill(BLANK));
      }
    }

    /* ------------------------------ CSI ------------------------------ */
    csi(f) {
      const raw = this.p === '' ? [] : this.p.split(';');
      const P = (i, d) => { const v = raw[i]; return v === undefined || v === '' || v === '0' ? d : parseInt(v, 10); };
      const cl = (v, a, b) => Math.max(a, Math.min(b, v));
      switch (f) {
        case 'A': this.y = cl(this.y - P(0, 1), this.top, this.bot); this.wrap = false; break;
        case 'B': this.y = cl(this.y + P(0, 1), this.top, this.bot); this.wrap = false; break;
        case 'C': this.x = cl(this.x + P(0, 1), 0, this.cols - 1); this.wrap = false; break;
        case 'D': this.x = cl(this.x - P(0, 1), 0, this.cols - 1); this.wrap = false; break;
        case 'E': this.y = cl(this.y + P(0, 1), this.top, this.bot); this.x = 0; this.wrap = false; break;
        case 'F': this.y = cl(this.y - P(0, 1), this.top, this.bot); this.x = 0; this.wrap = false; break;
        case 'G': case '`': this.x = cl(P(0, 1) - 1, 0, this.cols - 1); this.wrap = false; break;
        case 'd': this.y = cl(P(0, 1) - 1, this.top, this.bot); this.wrap = false; break;
        case 'H': case 'f':
          this.y = cl(P(0, 1) - 1, this.top, this.bot);
          this.x = cl(P(1, 1) - 1, 0, this.cols - 1);
          this.wrap = false; break;
        case 'J':
          if (f === 'J') {
            const m = parseInt(raw[0] || '0', 10);
            if (m === 0) this.fillRow(this.y, this.x, this.cols);
            else if (m === 1) this.fillRow(this.y, 0, this.x + 1);
            else if (m === 2 || m === 3) { for (let r = 0; r < this.rows; r++) this.fillRow(r, 0, this.cols); if (m === 3) this.clearScroll(); }
          } break;
        case 'K': {
          const m = parseInt(raw[0] || '0', 10);
          if (m === 0) this.fillRow(this.y, this.x, this.cols);
          else if (m === 1) this.fillRow(this.y, 0, this.x + 1);
          else if (m === 2) this.fillRow(this.y, 0, this.cols);
        } break;
        case 'L': this.insertLines(P(0, 1)); break;
        case 'M': this.deleteLines(P(0, 1)); break;
        case 'P': {                                                   // вырезание символов
          const n = P(0, 1), row = this.y;
          this.ch[row].copyWithin(this.x, Math.min(this.cols, this.x + n));
          this.at[row].copyWithin(this.x, Math.min(this.cols, this.x + n));
          this.fillRow(row, Math.max(0, this.cols - n), this.cols);
        } break;
        case '@': {                                                   // вставка пробелов
          const n = P(0, 1), row = this.y;
          this.ch[row].copyWithin(Math.min(this.cols, this.x + n), this.x);
          this.at[row].copyWithin(Math.min(this.cols, this.x + n), this.x);
          this.fillRow(row, this.x, Math.min(this.cols, this.x + n));
        } break;
        case 'X': { const n = P(0, 1); this.fillRow(this.y, this.x, Math.min(this.cols, this.x + n)); } break;
        case 'm': this.sgr(raw); break;
        case 's': this.sx = this.x; this.sy = this.y; this.sattr = this.attr; break;
        case 'u': this.x = this.sx; this.y = this.sy; this.attr = this.sattr; this.wrap = false; break;
        case 'r': {
          const t = cl(P(0, 1) - 1, 0, this.rows - 1), b = cl(P(1, this.rows) - 1, 0, this.rows - 1);
          this.top = t; this.bot = b; this.x = 0; this.y = this.top;
        } break;
        case 'h': if (this.priv && parseInt(raw[0], 10) === 25) this.cursorVis = true; break;
        case 'l': if (this.priv && parseInt(raw[0], 10) === 25) this.cursorVis = false; break;
        case 't':
          if (parseInt(raw[0], 10) === 8) this.resize(P(2, this.cols), P(1, this.rows));
          break;
        default: break;                                               // прочее — игнор
      }
    }
    sgr(raw) {
      let a = this.attr;
      if (!raw.length) a = BLANK;
      for (let i = 0; i < raw.length; i++) {
        const v = raw[i] === '' ? 0 : parseInt(raw[i], 10);
        if (v === 0) a = BLANK;
        else if (v === 1) a |= 256;
        else if (v === 4) a |= 512;
        else if (v === 7) a |= 1024;
        else if (v === 22) a &= ~256;
        else if (v === 24) a &= ~512;
        else if (v === 27) a &= ~1024;
        else if (v >= 30 && v <= 37) a = (a & ~0xf) | (v - 30);
        else if (v === 39) a = (a & ~0xf) | DEF_FG;
        else if (v >= 40 && v <= 47) a = (a & ~0xf0) | ((v - 40) << 4);
        else if (v === 49) a = (a & ~0xf0) | (DEF_BG << 4);
        else if (v >= 90 && v <= 97) a = (a & ~0xf) | (v - 90 + 8);
        else if (v >= 100 && v <= 107) a = (a & ~0xf0) | ((v - 100 + 8) << 4);
        else if ((v === 38 || v === 48) && raw[i + 1] === '5') {
          const c = color256(parseInt(raw[i + 2], 10) || 0);
          a = v === 38 ? (a & ~0xf) | c : (a & ~0xf0) | (c << 4);
          i += 2;
        }
      }
      this.attr = a;
    }
    resize(cols, rows) {
      cols = Math.max(20, Math.min(240, cols | 0));
      rows = Math.max(6, Math.min(120, rows | 0));
      if (cols === this.cols && rows === this.rows) return;
      const ch = [], at = [];
      for (let r = 0; r < rows; r++) {
        const cr = new Uint16Array(cols).fill(0x20), ar = new Uint16Array(cols).fill(BLANK);
        if (r < this.rows) {
          cr.set(this.ch[r].subarray(0, Math.min(cols, this.cols)));
          ar.set(this.at[r].subarray(0, Math.min(cols, this.cols)));
        }
        ch.push(cr); at.push(ar);
      }
      this.ch = ch; this.at = at;
      this.cols = cols; this.rows = rows;
      this.top = 0; this.bot = rows - 1;
      this.x = Math.min(this.x, cols - 1); this.y = Math.min(this.y, rows - 1);
    }

    /* ------------------------------ отрисовка ------------------------------ */
    render() {
      const frag = document.createDocumentFragment();
      for (let r = 0; r < this.rows; r++) {
        const div = document.createElement('div');
        div.className = 'trow';
        const cells = this.ch[r], ats = this.at[r];
        let last = -1;                                            // последний видимый столбец
        for (let c = this.cols - 1; c >= 0; c--)
          if (cells[c] !== 0x20 || ats[c] !== BLANK) { last = c; break; }
        if (this.cursorVis && r === this.y && last < this.x) last = this.x;
        let run = '', ra = -1;
        const flush = () => {
          if (!run) return;
          const s = document.createElement('span');
          let fg = ra & 0xf, bg = (ra >> 4) & 0xf;
          if (ra & 1024) { const t = fg; fg = bg; bg = t; }
          s.style.color = PAL[fg];
          if (bg !== DEF_BG) s.style.backgroundColor = PAL[bg];
          let deco = (ra & 512) ? 'underline' : '';
          if (ra & 256) s.style.fontWeight = 'bold';
          if (deco) s.style.textDecoration = deco;
          s.textContent = run;
          div.appendChild(s);
          run = '';
        };
        for (let c = 0; c <= last; c++) {
          let a = ats[c];
          if (this.cursorVis && r === this.y && c === this.x) a ^= 1024;
          if (a !== ra) { flush(); ra = a; }
          run += String.fromCharCode(cells[c]);
        }
        flush();
        frag.appendChild(div);
      }
      this.scr.textContent = '';
      this.scr.appendChild(frag);
    }
  }

  // OSC завершается BEL или ESC \ — отдельный мини-подсветка состояния.
  const proto = Terminal.prototype;
  const origStep = proto.step;
  proto.step = function (b) {
    if (this.st === 'oesc') { this.st = (b === 0x5c) ? 'g' : 'o'; return; }
    return origStep.call(this, b);
  };

  global.Term = Object.assign(global.Term || {}, { Terminal });
  if (typeof module !== 'undefined' && module.exports) module.exports = { Terminal };
})(typeof window !== 'undefined' ? window : globalThis);
