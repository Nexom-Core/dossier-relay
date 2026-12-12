// Dossier 2.0 (docs/2.0.md § 4): mailboxes kept on disk, deposit tokens, invite slots, the file
// store. `npm test`.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { spawn } from 'node:child_process';
const RELAY = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
const data = fs.mkdtempSync(`${os.tmpdir()}/dossier-relay-`);
const port = 21000 + Math.floor(Math.random() * 1000);
const base = `http://127.0.0.1:${port}`;
let relay;
async function start() {
  relay = spawn('node', [RELAY + '/server.js'], { env: { ...process.env, PORT: String(port), APNS_KEY: '', FCM_SERVICE_ACCOUNT: '', RELAY_DATA: data, RELAY_FILE_MAILBOX_BYTES: '700000', RELAY_INVITE_BYTES: '400000', RELAY_CONTACT_PER_SENDER: '5', RELAY_CONTACT_SENDER_PER_MINUTE: '1000' }, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise(r => relay.stdout.on('data', d => { if (String(d).includes('listening')) r(); }));
}
async function stop() {
  const gone = new Promise(r => relay.on('exit', r));
  relay.kill();
  await gone;
}
let failures = 0;
const check = (ok, what) => { console.log(ok ? 'ok  ' : 'FAIL', what); if (!ok) failures += 1; };
const post = async (path, body) => {
  const r = await fetch(base + path, { method: 'POST', body: JSON.stringify(body) });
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
    mailbox: crypto.createHash('sha256').update(Buffer.from(key, 'base64url')).digest('base64url'),
    collect(tokens) {
      const ts = now(), n = nonce();
      const tokensText = tokens ? `|${[...tokens].sort().join(',')}` : '';
      return post('/mailbox/collect', { key, ts, nonce: n, sig: signed(`collect|${ts}|${n}|-|-${tokensText}`), tokens });
    },
    ack(ids) {
      const ts = now(), n = nonce();
      return post('/mailbox/ack', { key, ts, nonce: n, ids, sig: signed(`ack|${ts}|${n}|${ids.join(',')}`) });
    },
    invite(path, slot, extra = '', blob, more = {}) {
      const ts = now(), n = nonce();
      const action = path.split('/').pop();
      return post(path, { key, slot, ts, nonce: n, blob, ...more, sig: signed(`invite-${action}|${ts}|${n}|${slot}${extra}`) });
    },
  };
}

await start();
check((await fetch(`${base}/health`)).ok, 'the relay starts with RELAY_DATA');

// The mailbox's ID is what the relay names it after (as HQ agents' mailboxes).
const ada = agent();
const token = crypto.randomBytes(32);
const tokenText = token.toString('base64url');
const blocked = crypto.randomBytes(32).toString('base64url');
check((await ada.collect([sha(token)])).status === 200, "Ada registers a contact's deposit token (only its hash)");
const deposit = (t, blob = 'sealed-' + nonce()) => post('/mailbox/deposit', { to: ada.mailbox, token: t, blob });
check((await deposit(tokenText, 'sealed-hello')).status === 200, 'a contact deposits with its token, unsigned');
check((await deposit(blocked)).status === 403, 'a token Ada never registered is refused');
check((await deposit(tokenText + '=')).status === 400, 'a token spelled differently is refused');

// Kept across a restart.
await stop();
await start();
let got = await ada.collect([sha(token)]);
check(got.status === 200 && got.body.items.length === 1 && got.body.items[0].blob === 'sealed-hello', 'the message is still there after a restart');
check((await ada.ack([got.body.items[0].id])).status === 200, 'acknowledged');
await stop();
await start();
got = await ada.collect([sha(token)]);
check(got.body.items.length === 0, '… and gone for good, restart or not');

// Blocking a contact: its token goes, with what it left waiting (before a restart too).
check((await deposit(tokenText, 'sealed-later')).status === 200, 'another message waits');
await stop();
await start();
got = await ada.collect([]);
check(got.body.items.length === 0, "blocking drops what that contact left waiting");
check((await deposit(tokenText)).status === 403, '… and refuses it from then on');
check((await ada.collect(null)).status === 200, "a 1.x collect (no token list) still works and keeps the list");
check((await deposit(tokenText)).status === 403, '… the blocked token stays refused');

// Invite slots: one guest, messages both ways, then closed.
const kestrel = agent();
const slot = crypto.randomBytes(16).toString('base64url');
check((await kestrel.invite('/invite/open', slot)).status === 200, 'Kestrel opens an invite slot');
check((await kestrel.invite('/invite/open', slot)).status === 409, 'the same slot can’t be opened twice');
check((await ada.invite('/invite/fetch', slot)).status === 403, "someone else's key can't read it");
const guest = crypto.randomBytes(32).toString('base64url');
check((await post('/invite/send', { slot, guest, blob: 'spake-b' })).status === 200, 'the guest answers');
check((await post('/invite/send', { slot, guest: crypto.randomBytes(32).toString('base64url'), blob: 'spake-x' })).status === 409, 'a second guest is refused: one guess only');
got = await kestrel.invite('/invite/fetch', slot);
check(got.status === 200 && got.body.messages.join() === 'spake-b', 'Kestrel reads the answer');
check((await kestrel.invite('/invite/send', slot, `|${sha('spake-a')}`, 'spake-a')).status === 200, 'Kestrel answers');
got = await post('/invite/fetch', { slot, guest });
check(got.status === 200 && got.body.messages.join() === 'spake-a', 'the guest reads it');
check((await post('/invite/fetch', { slot, guest: crypto.randomBytes(32).toString('base64url') })).status === 403, 'nobody else can');
check((await kestrel.invite('/invite/close', slot)).status === 200, 'Kestrel closes the slot');
check((await post('/invite/fetch', { slot, guest })).status === 410, 'a closed slot is gone');
// A QR invite waits a minute for its guest; a link invite (sent through another app) ten.
got = await kestrel.invite('/invite/open', crypto.randomBytes(16).toString('base64url'));
check(got.status === 200 && Math.abs(got.body.expires - Date.now() - 60_000) < 5_000, 'a QR invite waits one minute');
got = await kestrel.invite('/invite/open', crypto.randomBytes(16).toString('base64url'), '', undefined, { link: true });
check(got.status === 200 && Math.abs(got.body.expires - Date.now() - 600_000) < 5_000, 'a link invite waits ten minutes');

// The file store: a contact leaves a sealed file; Ada fetches it once.
check((await ada.collect([sha(token)])).status === 200, 'Ada takes the contact back');
const file = crypto.randomBytes(300_000);
const fetchToken = crypto.randomBytes(32);
const upload = (t, body = file) => fetch(`${base}/files/upload?to=${ada.mailbox}`, { method: 'POST', body, headers: { 'x-deposit-token': t, 'x-fetch-hash': sha(fetchToken) } });
check((await upload(blocked)).status === 403, 'a file needs a deposit token Ada registered');
const up = await upload(tokenText);
const { id } = await up.json();
check(up.status === 200 && /^[A-Za-z0-9_-]{22}$/.test(id), 'the contact uploads a sealed file');
await stop();
await start();
const get = t => fetch(`${base}/files/get?id=${id}`, { headers: { 'x-fetch-token': t } });
check((await get(crypto.randomBytes(32).toString('base64url'))).status === 404, 'the wrong fetch token gets nothing');
const fetched = await get(fetchToken.toString('base64url'));
check(fetched.status === 200 && Buffer.from(await fetched.arrayBuffer()).equals(file), 'Ada fetches it, after a restart too');
await new Promise(r => setTimeout(r, 200));
check((await get(fetchToken.toString('base64url'))).status === 404, '… once: then it’s gone');
check(!fs.existsSync(`${data}/files/${id}`), '… from the disk too');

// A mailbox the relay doesn't know (never collected, or dropped) isn't a refusal: the sender
// keeps the message for later, and isn't told it was removed.
const stranger = agent();
check((await post('/mailbox/deposit', { to: stranger.mailbox, token: tokenText, blob: 'x' })).status === 410, 'an unknown mailbox answers "gone", not "not allowed"');

// A full mailbox refuses a contact's message ("mailbox full") instead of dropping older ones:
// the sender keeps it and sends it after the owner has collected.
const bea = agent();
const beaToken = crypto.randomBytes(32);
check((await bea.collect([sha(beaToken)])).status === 200, 'Bea registers a contact');
const toBea = text => post('/mailbox/deposit', { to: bea.mailbox, token: beaToken.toString('base64url'), blob: text });
for (let n = 0; n < 5; n++) await toBea(`m${n}`);
check((await toBea('m5')).status === 507, 'one past the limit for one sender is refused');
let waitingForBea = (await bea.collect([sha(beaToken)])).body.items;
check(waitingForBea.map(i => i.blob).join() === 'm0,m1,m2,m3,m4', 'nothing waiting was dropped');
await bea.ack(waitingForBea.map(i => i.id));
check((await toBea('m5')).status === 200, 'once collected, the next one goes');

// One mailbox's files have a ceiling, so one sender can't fill the store for everyone.
const big = crypto.randomBytes(400_000);
const first = await upload(tokenText, big);
check(first.status === 200, 'a file within the mailbox’s share is taken');
check((await upload(tokenText, big)).status === 507, '… one past it is refused');
// Blocking that contact drops its files too.
const firstId = (await first.json()).id;
const blocked2 = (await ada.collect([])).status === 200;
// Deleted from disk a moment later (in the background).
for (let i = 0; i < 20 && fs.existsSync(`${data}/files/${firstId}`); i++) await new Promise(r => setTimeout(r, 50));
check(blocked2 && !fs.existsSync(`${data}/files/${firstId}`), "blocking drops the contact's files");
check((await upload(tokenText, big)).status === 403, '… and it can’t leave more');

// Invite messages waiting in memory have a ceiling relay-wide.
const owners = [agent(), agent(), agent()];
let refused = false;
for (const owner of owners) {
  const s2 = crypto.randomBytes(16).toString('base64url');
  await owner.invite('/invite/open', s2);
  for (let i = 0; i < 4; i++) {
    const blob = 'c'.repeat(150_000);
    const r = await owner.invite('/invite/send', s2, `|${sha(blob)}`, blob);
    if (r.status === 503) refused = true;
  }
}
check(refused, 'invite messages past the relay-wide ceiling are refused');

// Report: what the reporter chose to send, kept for review.
check((await post('/report', { mailbox: kestrel.mailbox, note: 'spam', messages: [{ text: 'buy now', sentAt: 1, fromThem: true }] })).status === 200, 'a report is taken');
const reports = fs.readdirSync(`${data}/reports`);
check(reports.length === 1 && JSON.parse(fs.readFileSync(`${data}/reports/${reports[0]}`, 'utf8')).messages[0].text === 'buy now', '… and kept for review');
check((await post('/report', { mailbox: 'nope', messages: [] })).status === 400, 'a report must name a mailbox');

await stop();
fs.rmSync(data, { recursive: true, force: true });
if (failures) { console.log(`${failures} failed`); process.exit(1); }
console.log('contacts on the relay: all passed');
