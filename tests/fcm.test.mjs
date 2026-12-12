// Android pushes through Firebase, against a fake Google server with a throwaway key: `npm test`.
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
const RELAY = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const { WebSocket } = await import(RELAY + '/node_modules/ws/wrapper.mjs');
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const seen = [];
let tokenCalls = 0;
const google = http.createServer((req, res) => {
  let body = ''; req.on('data', c => body += c); req.on('end', () => {
    if (req.url === '/token') {
      tokenCalls++;
      const jwt = new URLSearchParams(body).get('assertion').split('.');
      const ok = crypto.verify('sha256', Buffer.from(jwt[0] + '.' + jwt[1]), publicKey, Buffer.from(jwt[2], 'base64url'));
      const claims = JSON.parse(Buffer.from(jwt[1], 'base64url'));
      if (!ok || claims.iss !== 'relay@test.iam' || !claims.scope.includes('firebase.messaging')) { res.writeHead(401); return res.end('{}'); }
      res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ access_token: 'AT1', expires_in: 3599 }));
    }
    seen.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(body) });
    const token = JSON.parse(body).message.token;
    if (token.startsWith('gone')) { res.writeHead(404); return res.end(JSON.stringify({ error: { code: 404, status: 'NOT_FOUND', details: [{ errorCode: 'UNREGISTERED' }] } })); }
    res.writeHead(200); res.end('{"name":"x"}');
  });
}).listen(0);
await new Promise(r => google.on('listening', r));
const g = `http://127.0.0.1:${google.address().port}`;
const port = 18000 + Math.floor(Math.random() * 1000);
const relay = spawn('node', [RELAY + '/server.js'], { env: { ...process.env, PORT: String(port),
  FCM_SERVICE_ACCOUNT: JSON.stringify({ project_id: 'dossier-test', client_email: 'relay@test.iam', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }) }),
  FCM_TOKEN_URL: g + '/token', FCM_SEND_URL: g }, stdio: ['ignore', 'pipe', 'inherit'] });
let out = ''; relay.stdout.on('data', d => { out += d; });
await new Promise(r => setTimeout(r, 700));
const health = await (await fetch(`http://127.0.0.1:${port}/health`)).text();
const host = crypto.generateKeyPairSync('ed25519');
const raw = host.publicKey.export({ type: 'spki', format: 'der' }).subarray(12).toString('base64url');
const ws = new WebSocket(`ws://127.0.0.1:${port}/host?key=${raw}`);
const invalid = [];
await new Promise(resolve => ws.on('message', m => {
  const msg = JSON.parse(m);
  if (msg.type === 'challenge') ws.send(JSON.stringify({ type: 'auth', sig: crypto.sign(null, Buffer.from('host:' + msg.nonce), host.privateKey).toString('base64url') }));
  if (msg.type === 'ready') resolve();
  if (msg.type === 'push-invalid') invalid.push(msg.token);
}));
const good = 'fGx1abcd:APA91bH-firebase_token_example_long';
const gone = 'gone1234:APA91bH-firebase_token_example_long';
ws.send(JSON.stringify({ type: 'push', kind: 'sos', targets: [{ token: good, sandbox: false, badge: 3 }, { token: gone, sandbox: false }, { token: 'not a token', sandbox: false }] }));
ws.send(JSON.stringify({ type: 'push', kind: 'message', targets: [{ token: good, sandbox: false }] }));
await new Promise(r => setTimeout(r, 800));
const check = (c, what) => { console.log((c ? 'ok  ' : 'FAIL') + ' ' + what); if (!c) process.exitCode = 1; };
check(health === 'ok', 'health says only ok (which push services are on is in the start-up log)');
check(seen.length === 3, 'three sends (bad token skipped): ' + seen.length);
check(tokenCalls === 1, 'access token cached');
check(seen.every(s => s.url === '/v1/projects/dossier-test/messages:send' && s.auth === 'Bearer AT1'), 'url and auth');
const sos = seen.find(s => s.body.message.token === good && s.body.message.data.kind === 'sos');
check(sos && sos.body.message.android.priority === 'HIGH' && !sos.body.message.android.collapse_key && !sos.body.message.notification, 'sos: data only, high, no collapse');
check(JSON.stringify(sos.body.message.data) === '{"kind":"sos"}', 'only the kind is sent');
const msg = seen.find(s => s.body.message.data.kind === 'message');
check(msg && msg.body.message.android.collapse_key === 'message', 'messages collapse');
check(invalid.length === 1 && invalid[0] === gone, 'unregistered token reported to HQ');
check(out.includes('android on'), 'start-up log');
ws.close(); relay.kill(); google.close();
