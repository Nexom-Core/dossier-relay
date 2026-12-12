// What someone could do on purpose: fill the file store with uploads they cut short, or get round
// Mute with urgent alerts. Against a fake Apple: `npm test`.
import crypto from 'node:crypto';
import http2 from 'node:http2';
import { spawn } from 'node:child_process';
const RELAY = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
import fs from 'node:fs';
import os from 'node:os';
const data = fs.mkdtempSync(os.tmpdir() + '/dossier-mute-');
const seen = [];
const apple = http2.createServer();
apple.on('stream', (stream, headers) => {
  let body = ''; stream.on('data', d => { body += d; });
  stream.on('end', () => { seen.push(JSON.parse(body)); stream.respond({ ':status': 200 }); stream.end(); });
});
await new Promise(r => apple.listen(0, r));
const key = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
const port = 22000 + Math.floor(Math.random() * 1000);
const start = () => spawn('node', [RELAY + '/server.js'], { env: { ...process.env, PORT: String(port), APNS_KEY: key, APNS_KEY_ID: 'K', APNS_TEAM_ID: 'T', APNS_TOPIC: 'x', APNS_URL: `http://127.0.0.1:${apple.address().port}`, FCM_SERVICE_ACCOUNT: '', RELAY_DATA: data, RELAY_FILE_BYTES: '1000000' }, stdio: ['ignore', 'pipe', 'inherit'] });
let relay = start();
const listening = () => new Promise(r => relay.stdout.on('data', d => { if (String(d).includes('listening')) r(); }));
await listening();
const check = (c, what) => { console.log((c ? 'ok  ' : 'FAIL') + ' ' + what); if (!c) process.exitCode = 1; };
const post = async (path, body) => (await fetch(`http://127.0.0.1:${port}${path}`, { method: 'POST', body: JSON.stringify(body) })).json();
const sha = b => crypto.createHash('sha256').update(b).digest('base64url');
const me = crypto.generateKeyPairSync('ed25519');
const mine = me.publicKey.export({ format: 'jwk' }).x;
const signed = text => crypto.sign(null, Buffer.from(text), me.privateKey).toString('base64url');
const token = crypto.randomBytes(32), phone = 'a'.repeat(64);
const call = (path, text, more) => { const ts = Math.floor(Date.now() / 1000), nonce = crypto.randomBytes(16).toString('base64url'); return post(path, { key: mine, ts, nonce, sig: signed(text(ts, nonce)), ...more }); };
const collect = () => call('/mailbox/collect', (t, n) => `collect|${t}|${n}|${phone}:0|-|${sha(token)}`, { push: { token: phone, sandbox: false }, tokens: [sha(token)] });
const deposit = wake => post('/mailbox/deposit', { to: sha(Buffer.from(mine, 'base64url')), token: token.toString('base64url'), blob: 'x' + Math.random(), wake });
const wait = () => new Promise(r => setTimeout(r, 300));
import net from 'node:net';

// MARK: Uploads cut short give their room back.
await collect();
const to = sha(Buffer.from(mine, 'base64url'));
const cutShort = () => new Promise(resolve => {
  const s = net.connect(port, '127.0.0.1', () => {
    s.write(`POST /files/upload?to=${to} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 400000\r\nx-deposit-token: ${token.toString('base64url')}\r\nx-fetch-hash: ${sha(crypto.randomBytes(32))}\r\n\r\n`);
    s.write(Buffer.alloc(1000));
    setTimeout(() => { s.destroy(); resolve(); }, 150);
  });
});
for (let i = 0; i < 4; i++) await cutShort();
await wait();
const whole = await fetch(`http://127.0.0.1:${port}/files/upload?to=${to}`, { method: 'POST', body: crypto.randomBytes(300_000), headers: { 'x-deposit-token': token.toString('base64url'), 'x-fetch-hash': sha(crypto.randomBytes(32)) } });
check(whole.status === 200, `after four uploads cut short (1.6 MB of a 1 MB store), a whole one still fits (${whole.status})`);

// MARK: Urgent alerts: a few per contact, so Mute can't be got round; an SOS still gets through.
const pushes = () => seen.filter(p => p.aps?.['interruption-level'] === 'time-sensitive' || JSON.stringify(p).includes('Urgent')).length;
const before = seen.length;
for (let i = 0; i < 6; i++) { await deposit('urgent'); }
await wait();
const urgent = seen.length - before;
check(urgent >= 1, 'an urgent message (an SOS) wakes the phone');
check(urgent <= 3, `six urgent messages from one contact wake it at most three times an hour (${urgent})`);
const other = crypto.randomBytes(32);
await call('/mailbox/collect', (t, n) => `collect|${t}|${n}|${phone}:0|-|${[sha(token), sha(other)].sort().join(',')}`, { push: { token: phone, sandbox: false }, tokens: [sha(token), sha(other)] });
const fromOther = seen.length;
await post('/mailbox/deposit', { to: sha(Buffer.from(mine, 'base64url')), token: other.toString('base64url'), blob: 'x' + Math.random(), wake: 'urgent' });
await wait();
check(seen.length === fromOther + 1, "another contact's SOS still gets through");
relay.kill(); apple.close(); fs.rmSync(data, { recursive: true, force: true }); process.exit();
