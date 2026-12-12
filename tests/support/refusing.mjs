// For the engine's tests: a relay in front of the real one that passes everything through, except
// that while the file REFUSE exists it refuses deposits as "not allowed", as a malicious relay
// could (to make a contact look as if they removed you). PORT, TARGET (the real relay's port).
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';

const target = Number(process.env.TARGET);
const refuse = process.env.REFUSE;
const server = http.createServer((req, res) => {
  if (req.url.startsWith('/mailbox/deposit') && fs.existsSync(refuse)) {
    req.resume();
    res.writeHead(403, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ error: 'not allowed' }));
  }
  const out = http.request({ host: '127.0.0.1', port: target, path: req.url, method: req.method, headers: req.headers }, back => {
    res.writeHead(back.statusCode, back.headers);
    back.pipe(res);
  });
  out.on('error', () => { res.writeHead(502); res.end(); });
  req.pipe(out);
});
server.on('upgrade', (req, socket, head) => {
  const out = net.connect(target, '127.0.0.1', () => {
    out.write(`${req.method} ${req.url} HTTP/1.1\r\n${Object.entries(req.headers).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`);
    if (head.length) out.write(head);
    socket.pipe(out).pipe(socket);
  });
  out.on('error', () => socket.destroy());
  socket.on('error', () => out.destroy());
});
server.listen(Number(process.env.PORT || 0), '127.0.0.1', () => console.log(`listening on ${server.address().port}`));
