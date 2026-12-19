// Closing a mailbox (Dossier erased on a phone): only its owner can, it's idempotent, everything
// waiting for it goes, and contacts writing to it are told "closed" (a 403, so apps from before
// this still show their messages as not delivered rather than waiting forever). `npm test`.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { spawn } from 'node:child_process';
const RELAY = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const data = fs.mkdtempSync(`${os.tmpdir()}/dossier-relay-`);
const port = 23000 + Math.floor(Math.random() * 1000);
const base = `http://127.0.0.1:${port}`;
let relay;
async function start() {
  relay = spawn('node', [RELAY + '/server.js'], { env: { ...process.env, PORT: String(port), APNS_KEY: '', FCM_SERVICE_ACCOUNT: '', RELAY_DATA: data, RELAY_CLOSED_MAX: '3' }, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise(r => relay.stdout.on('data', d => { if (String(d).includes('listening')) r(); }));
}
async function stop() {
  const gone = new Promise(r => relay.on('exit', r));
  relay.kill();
  await gone;
}
let failures = 0;
const check = (ok, what) => { console.log(ok ? 'ok  ' : 'FAIL', what); if (!ok) failures += 1; };
// Each scenario from an address of its own (the relay limits per address).
let address = '10.0.0.1';
const post = async (path, body) => {
  // A relay that crashed fails the check instead of hanging the test.
  const r = await fetch(base + path, { method: 'POST', body: JSON.stringify(body), headers: { 'x-forwarded-for': address }, signal: AbortSignal.timeout(10_000) }).catch(() => null);
  if (!r) return { status: 0, body: null };
  return { status: r.status, body: await r.json().catch(() => null) };
};
const sha = b => crypto.createHash('sha256').update(b).digest('base64url');
const nonce = () => crypto.randomBytes(16).toString('base64url');
const now = () => Math.floor(Date.now() / 1000);
function agent() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'jwk' }).x;
  const signed = text => crypto.sign(null, Buffer.from(text), privateKey).toString('base64url');
  return {
    key,
    signed,
    mailbox: crypto.createHash('sha256').update(Buffer.from(key, 'base64url')).digest('base64url'),
    collectBody(tokens, ts = now()) {
      const n = nonce();
      const tokensText = tokens ? `|${[...tokens].sort().join(',')}` : '';
      return { key, ts, nonce: n, sig: signed(`collect|${ts}|${n}|-|-${tokensText}`), tokens };
    },
    collect(tokens, ts) { return post('/mailbox/collect', this.collectBody(tokens, ts)); },
    closeBody(ts = now()) {
      const n = nonce();
      return { key, ts, nonce: n, sig: signed(`mailbox-close|${ts}|${n}|`) };
    },
    close(ts) { return post('/mailbox/close', this.closeBody(ts)); },
  };
}

await start();
const ada = agent();
const token = crypto.randomBytes(32);
const tokenText = token.toString('base64url');
check((await ada.collect([sha(token)])).status === 200, "Ada registers Rudra's deposit token");
const deposit = (blob = 'sealed-' + nonce()) => post('/mailbox/deposit', { to: ada.mailbox, token: tokenText, blob });
check((await deposit('waiting')).status === 200, 'Rudra leaves a message');
const fetchToken = crypto.randomBytes(32);
const up = await fetch(`${base}/files/upload?to=${ada.mailbox}`, { method: 'POST', body: crypto.randomBytes(1000), headers: { 'x-deposit-token': tokenText, 'x-fetch-hash': sha(fetchToken) } });
check(up.status === 200, '… and a file');
const fileId = (await up.json()).id;

// Only Ada's own key closes Ada's mailbox.
const mallory = agent();
check((await post('/mailbox/close', { key: ada.key })).status === 403, 'an unsigned close is refused');
const forged = ada.closeBody();
forged.sig = mallory.signed(`mailbox-close|${forged.ts}|${forged.nonce}|`);
check((await post('/mailbox/close', forged)).status === 403, "a close signed with someone else's key is refused");
const wrongText = ada.closeBody();
wrongText.sig = ada.signed(`collect|${wrongText.ts}|${wrongText.nonce}|`);
check((await post('/mailbox/close', wrongText)).status === 403, 'a signature over anything else is refused');
const old = ada.closeBody();
old.ts = now() - 3600;
old.sig = ada.signed(`mailbox-close|${old.ts}|${old.nonce}|`);
check((await post('/mailbox/close', old)).status === 403, 'an old signature is refused');
check((await deposit()).status === 200, '… and the mailbox still takes messages');

// Ada closes it (erasing Dossier on her phone).
const closing = ada.closeBody();
check((await post('/mailbox/close', closing)).status === 200, 'Ada closes her mailbox');
check((await post('/mailbox/close', closing)).status === 403, 'the same request again is a replay: refused');
check((await ada.close()).status === 200, 'closing again is fine (idempotent)');
let got = await deposit();
check(got.status === 403 && got.body?.closed === true, 'Rudra is told the mailbox is closed (403, closed)');
for (let i = 0; i < 20 && fs.existsSync(`${data}/mailboxes/${ada.mailbox}`); i++) await new Promise(r => setTimeout(r, 50));
check(!fs.existsSync(`${data}/mailboxes/${ada.mailbox}`), 'nothing is kept for it on disk');
for (let i = 0; i < 20 && fs.existsSync(`${data}/files/${fileId}`); i++) await new Promise(r => setTimeout(r, 50));
check(!fs.existsSync(`${data}/files/${fileId}`), '… its files neither');
const fileGet = await fetch(`${base}/files/get?id=${fileId}`, { headers: { 'x-fetch-token': fetchToken.toString('base64url') } });
check(fileGet.status === 404, '… nor can they be fetched');
const upAfter = await fetch(`${base}/files/upload?to=${ada.mailbox}`, { method: 'POST', body: crypto.randomBytes(10), headers: { 'x-deposit-token': tokenText, 'x-fetch-hash': sha(fetchToken) } });
check(upAfter.status === 403 && (await upAfter.json()).closed === true, 'no new files go to it (closed)');

// Survives a restart.
await stop();
await start();
got = await deposit();
check(got.status === 403 && got.body?.closed === true, 'still closed after a restart');

// The same key collecting again (a backup restored on a new phone) opens it again.
got = await ada.collect([sha(token)], now() + 2);
check(got.status === 200 && got.body.items.length === 0, 'collecting with the same key (signed after the close) opens it again, empty');
check((await deposit()).status === 200, '… and Rudra can write again');

// A mailbox the relay never had: closing it is fine, and leaves nothing behind.
const stranger = agent();
check((await stranger.close()).status === 200, 'closing a mailbox the relay never had is fine');
got = await post('/mailbox/deposit', { to: stranger.mailbox, token: tokenText, blob: 'x' });
check(got.status === 410, '… and it stays unknown (nothing kept for it)');

// A collect signed before the close (one in flight, or replayed) never opens it again.
address = '10.0.0.2';
const bea = agent();
const beaToken = crypto.randomBytes(32);
check((await bea.collect([sha(beaToken)], now() - 30)).status === 200, 'Bea has a contact');
const inFlight = bea.collectBody([sha(beaToken)], now() - 5);
check((await bea.close()).status === 200, 'Bea closes her mailbox');
got = await post('/mailbox/collect', inFlight);
check(got.status === 403 && got.body?.closed === true, 'a collect signed before the close is refused');
got = await post('/mailbox/deposit', { to: bea.mailbox, token: beaToken.toString('base64url'), blob: 'x' });
check(got.status === 403 && got.body?.closed === true, '… and the mailbox stays closed');
// Only a token that was allowed when it closed hears "closed"; anyone else, as if unknown.
got = await post('/mailbox/deposit', { to: bea.mailbox, token: crypto.randomBytes(32).toString('base64url'), blob: 'x' });
check(got.status === 410 && got.body?.closed === undefined, 'a token never allowed there learns nothing (as an unknown mailbox)');
const strangerUp = await fetch(`${base}/files/upload?to=${bea.mailbox}`, { method: 'POST', body: crypto.randomBytes(10), headers: { 'x-deposit-token': crypto.randomBytes(32).toString('base64url'), 'x-fetch-hash': sha(fetchToken), 'x-forwarded-for': address } });
check(strangerUp.status === 403 && (await strangerUp.json()).closed === undefined, '… for files too');

// A close signed before the owner's last collect is refused, after a restart too.
address = '10.0.0.3';
const cai = agent();
check((await cai.collect([sha(token)])).status === 200, 'Cai collects');
const stale = cai.closeBody(now() - 30);
await stop();
await start();
check((await post('/mailbox/close', stale)).status === 403, 'a close older than the last collect is refused (after a restart)');
check((await post('/mailbox/deposit', { to: cai.mailbox, token: tokenText, blob: 'x' })).status === 200, "… and Cai's mailbox stays open");

// Closes that leave a mark count against the address's limit for new mailboxes (20 an hour,
// shared with making them); closing one the relay doesn't have leaves nothing and is never limited,
// so a phone behind a shared address can always close its own.
address = '10.0.0.4';
const boxes = [];
for (let i = 0; i < 10; i++) { const a = agent(); await a.collect([sha(token)]); boxes.push(a); }
let limited = 0;
for (const a of boxes) if ((await a.close()).status === 429) limited += 1;
check(limited === 0, 'ten mailboxes made and closed from one address: all closed');
const eleventh = agent();
check((await eleventh.collect([sha(token)])).status === 429, 'the 21st mailbox-making request in an hour from one address is refused');
address = '10.0.0.5';
let unknownLimited = 0;
for (let i = 0; i < 25; i++) if ((await agent().close()).status === 429) unknownLimited += 1;
check(unknownLimited === 0, 'closing mailboxes the relay never had is never limited');

// Closing still answers when its folder can't be removed; the mark is kept first.
address = '10.0.0.5';
const dee = agent();
check((await dee.collect([sha(token)])).status === 200, 'Dee has a contact');
const stuck = `${data}/mailboxes/${dee.mailbox}/stuck`;
fs.mkdirSync(stuck, { recursive: true });
fs.writeFileSync(`${stuck}/file`, 'x');
fs.chmodSync(stuck, 0o500);
try { got = await dee.close(); } finally { fs.chmodSync(stuck, 0o700); }
check(got.status === 200, 'a close answers even when the disk refuses to delete');
got = await post('/mailbox/deposit', { to: dee.mailbox, token: tokenText, blob: 'x' });
check(got.status === 403 && got.body?.closed === true, '… and the mailbox is closed');

// The marks are bounded (RELAY_CLOSED_MAX here 3): the one ending first goes.
address = '10.0.0.6';
const many = [agent(), agent(), agent()];
for (const a of many) { await a.collect([sha(token)]); await new Promise(r => setTimeout(r, 5)); await a.close(); }
// Bea, Dee and the three: Bea and Dee went first.
const closedFor = async a => (await post('/mailbox/deposit', { to: a.mailbox, token: a === bea ? beaToken.toString('base64url') : tokenText, blob: 'x' })).status;
check((await closedFor(bea)) === 410 && (await closedFor(dee)) === 410, 'the oldest marks go when there are too many');
check((await Promise.all(many.map(closedFor))).every(s => s === 403), '… the newest stay');

// An upload that finishes after the contact was removed isn't kept.
address = '10.0.0.7';
const eve = agent();
const eveToken = crypto.randomBytes(32);
check((await eve.collect([sha(eveToken)])).status === 200, 'Eve has a contact');
const http = await import('node:http');
const filesBefore = fs.readdirSync(`${data}/files`).length;
const late = await new Promise(resolve => {
  const req = http.request(`${base}/files/upload?to=${eve.mailbox}`, { method: 'POST', headers: { 'x-deposit-token': eveToken.toString('base64url'), 'x-fetch-hash': sha(fetchToken), 'content-length': 2000, 'x-forwarded-for': address } }, res => {
    let text = ''; res.on('data', d => { text += d; }); res.on('end', () => resolve({ status: res.statusCode, text }));
  });
  req.write(crypto.randomBytes(1000));
  setTimeout(async () => {
    await eve.collect([]); // Eve removes the contact meanwhile
    req.end(crypto.randomBytes(1000));
  }, 200);
});
check(late.status === 403, 'an upload finishing after the contact was removed is refused');
await new Promise(r => setTimeout(r, 100));
check(fs.readdirSync(`${data}/files`).length === filesBefore, '… and nothing is kept');

await stop();
fs.rmSync(data, { recursive: true, force: true });
if (failures) { console.log(`${failures} failed`); process.exit(1); }
console.log('closing a mailbox: all passed');
