// Small relay for the Temp Mail Generator app: forwards to a fixed list of temp-mail APIs and serves update files.
const http = require('http');
const fs = require('fs');
const path = require('path');
const ALLOWED = ['api.mail.tm', 'api.mail.gw', 'api.guerrillamail.com'];
const UPDATE_DIR = __dirname;
const PORT = process.env.PORT || 3000;

function send(res, code, body, type) {
  res.writeHead(code, { 'Content-Type': type || 'text/plain; charset=utf-8' });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/' || url.pathname === '/health') return send(res, 200, 'ok');
    if (url.pathname.startsWith('/update/')) {
      const name = path.basename(url.pathname);
      const file = path.join(UPDATE_DIR, name);
      if (!/^(version\.json|[A-Za-z0-9._-]+\.apk)$/.test(name) || !fs.existsSync(file)) return send(res, 404, 'not found');
      const type = name.endsWith('.json') ? 'application/json' : name.endsWith('.apk') ? 'application/vnd.android.package-archive' : 'application/octet-stream';
      res.writeHead(200, { 'Content-Type': type, 'Content-Length': fs.statSync(file).size, 'Cache-Control': 'no-cache' });
      return fs.createReadStream(file).pipe(res);
    }
    const m = url.pathname.match(/^\/p\/([^/]+)(\/.*)?$/);
    if (m) {
      const host = m[1];
      if (!ALLOWED.includes(host)) return send(res, 403, 'host not allowed');
      const target = 'https://' + host + (m[2] || '/') + url.search;
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = chunks.length ? Buffer.concat(chunks) : undefined;
      const headers = {};
      for (const h of ['content-type', 'authorization', 'accept']) if (req.headers[h]) headers[h] = req.headers[h];
      const r = await fetch(target, { method: req.method, headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : body });
      const buf = Buffer.from(await r.arrayBuffer());
      res.writeHead(r.status, { 'Content-Type': r.headers.get('content-type') || 'application/json' });
      return res.end(buf);
    }
    send(res, 404, 'not found');
  } catch (e) {
    send(res, 502, 'relay error: ' + e.message);
  }
});
server.listen(PORT, () => console.log('hub listening on ' + PORT));
