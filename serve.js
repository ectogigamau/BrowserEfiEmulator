/* BrowserUefiEmulator/serve.js — крошечный статический сервер для запуска UI по http://
 * (Worker'ам и fetch http-политика нужна; file:// их блокирует).
 *
 *   node BrowserUefiEmulator/serve.js [порт]      (по умолчанию 8080)
 *
 * Раздаёт содержимое BrowserUefiEmulator/, плюс:
 *   /fd/FV_RECOVERY.fd -> fd/FV_RECOVERY.fd рядом с serve.js, иначе ..\temp\fd\FV_RECOVERY.fd
 *   /fd/OVMF.fd        -> fd/OVMF.fd рядом с serve.js, иначе ..\Build\OvmfX64\DEBUG_VS2019\FV\OVMF.fd
 * Без внешних зависимостей.
 */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const PORT = Number(process.argv[2] || 8080);
// первый существующий кандидат: локально fd/ (standalone-релиз), иначе пути edk2-дерева
const CANDIDATES = {
  '/fd/FV_RECOVERY.fd': [path.join(ROOT, 'fd', 'FV_RECOVERY.fd'), path.join(ROOT, '..', 'temp', 'fd', 'FV_RECOVERY.fd')],
  '/fd/OVMF.fd': [path.join(ROOT, 'fd', 'OVMF.fd'), path.join(ROOT, '..', 'Build', 'OvmfX64', 'DEBUG_VS2019', 'FV', 'OVMF.fd')]
};
const EXTRA = {};
for (const [url, list] of Object.entries(CANDIDATES)) {
  EXTRA[url] = list.find((f) => fs.existsSync(f)) || list[list.length - 1];
}
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.fd': 'application/octet-stream',
  '.rom': 'application/octet-stream',
  '.bin': 'application/octet-stream',
  '.map': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml'
};

http.createServer((req, res) => {
  let urlPath;
  try { urlPath = decodeURIComponent(new URL(req.url, 'http://localhost').pathname); }
  catch (e) { res.writeHead(400); res.end('bad url'); return; }
  if (urlPath === '/') urlPath = '/index.html';

  let file = EXTRA[urlPath];
  if (!file) {
    file = path.normalize(path.join(ROOT, urlPath));
    if (!file.startsWith(ROOT + path.sep) && file !== ROOT) {
      res.writeHead(403); res.end('forbidden'); return;
    }
  }
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) { res.writeHead(404); res.end('not found: ' + urlPath); return; }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
      'Content-Length': st.size,
      'Cache-Control': 'no-cache'
    });
    fs.createReadStream(file).pipe(res);
  });
}).listen(PORT, '127.0.0.1', () => {
  console.log('BrowserUefiEmulator: http://127.0.0.1:' + PORT + '/');
  console.log('FD: http://127.0.0.1:' + PORT + '/fd/FV_RECOVERY.fd (if built by make-fd.js)');
});
