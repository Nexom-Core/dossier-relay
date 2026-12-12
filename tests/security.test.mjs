// The relay's defences (docs/Security-Review.md): `npm test`.
import net from 'node:net';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
const RELAY = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const port = 19000 + Math.floor(Math.random() * 1000);
const relay = spawn('node', [RELAY + '/server.js'], { env: { ...process.env, PORT: String(port), APNS_KEY: '', FCM_SERVICE_ACCOUNT: '' }, stdio: ['ignore', 'pipe', 'inherit'] });
await new Promise(r => relay.stdout.on('data', d => { if (String(d).includes('listening')) r(); }));
const base = `http://127.0.0.1:${port}`;
let failures = 0;
const check = (ok, what) => { console.log(ok ? 'ok  ' : 'FAIL', what); if (!ok) failures += 1; };

// S1: a request line Node can't parse as a URL doesn't take the relay down.
await new Promise(resolve => {
  const s = net.connect(port, '127.0.0.1', () => s.write('GET http://[ HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n'));
  s.on('close', resolve); s.on('error', resolve); setTimeout(() => { s.destroy(); resolve(); }, 1000);
});
await new Promise(r => setTimeout(r, 200));
check(relay.exitCode === null && (await fetch(`${base}/health`)).ok, 'a malformed upgrade request leaves the relay running');
check((await (await fetch(`${base}/health`)).text()) === 'ok', '/health says only ok');

// S9: a signed collect can't be replayed, even with the key spelled differently.
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const key = publicKey.export({ format: 'jwk' }).x;
const collect = async (keyText, ts, nonce) => {
  const sig = crypto.sign(null, Buffer.from(`collect|${ts}|${nonce}|-|-`), privateKey).toString('base64url');
  const r = await fetch(`${base}/mailbox/collect`, { method: 'POST', body: JSON.stringify({ key: keyText, ts, nonce, sig }) });
  return r.status;
};
const ts = Math.floor(Date.now() / 1000), nonce = crypto.randomBytes(16).toString('base64url');
check(await collect(key, ts, nonce) === 200, 'a signed collect is accepted');
check(await collect(key, ts, nonce) === 403, 'the same collect again is refused');
check(await collect(key + '=', ts, nonce) === 403, '… also with the key spelled with padding');
check(await collect(' ' + key, ts, nonce) === 403, '… or with a space');
check(await collect(key, ts - 400, crypto.randomBytes(16).toString('base64url')) === 403, 'an old signature is refused');

// S7: one address can't flood mailbox requests.
let limited = false;
for (let i = 0; i < 130 && !limited; i++) limited = (await collect(key, Math.floor(Date.now() / 1000), crypto.randomBytes(16).toString('base64url'))) === 429;
check(limited, 'one address is slowed down after its share of mailbox requests');

// /privacy: NexomCore's relay points to the website's policy; another operator's relay serves its own.
const nexom = await fetch(`${base}/privacy`, { redirect: 'manual' });
check(nexom.status === 302 && nexom.headers.get('location') === 'https://www.nexomcore.com/dossier/privacy', "NexomCore's relay sends /privacy to the website's policy");
relay.kill();
const port2 = port + 1000;
const own = spawn('node', [RELAY + '/server.js'], { env: { ...process.env, PORT: String(port2), APNS_KEY: '', FCM_SERVICE_ACCOUNT: '', POLICY_OPERATOR: 'Example Co', POLICY_CONTACT: 'privacy@example.com' }, stdio: ['ignore', 'pipe', 'inherit'] });
await new Promise(r => own.stdout.on('data', d => { if (String(d).includes('listening')) r(); }));
const page = await fetch(`http://127.0.0.1:${port2}/privacy`, { redirect: 'manual' });
const text = await page.text();
check(page.status === 200 && text.includes('Example Co') && text.includes('privacy@example.com'), "another operator's relay serves its own policy, with its name and contact");
own.kill();
if (failures) { console.log(`${failures} failed`); process.exit(1); }
console.log('relay defences: all passed');
