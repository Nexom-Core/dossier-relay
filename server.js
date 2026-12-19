// Dossier relay.
//
// A Mac ("host") keeps a control WebSocket open at /host and proves it owns its vault ID with an
// Ed25519 signature. A device that can't reach the Mac directly connects to /connect?vault=ID; the
// relay asks the host (over the control socket) to open /accept for that session, then pipes the two
// sockets message-for-message. Everything inside is Dossier's end-to-end encrypted channel: the relay
// sees only ciphertext, sizes and timing.
//
// Mailboxes (for when the Mac is offline): each agent has a mailbox named after the hash of its
// mailbox signing key. Only senders the owner allowed (other agents, whose keys HQ hands out) can
// drop an end-to-end sealed message in, each signed and within a per-sender quota; only the owner
// can collect and delete them. Every signed request is single-use. Kept for at most 30 days: in
// memory, or (RELAY_DATA=<folder>) on disk, so they survive a restart. The senders also give HQ a
// copy once it's back.
//
// Dossier 2.0 (docs/2.0.md § 4): contacts outside a team. A mailbox also accepts deposits carrying
// a deposit token the owner registered (only its SHA-256); invite slots carry the one-minute
// exchange that adds a contact; and a file store keeps sealed files until fetched once.

import http from 'node:http';
import http2 from 'node:http2';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { WebSocketServer } from 'ws';

const PORT = Number(process.env.PORT || 8080);
// This relay's name, as signed requests are bound to it ("dossier relay v2|<name>|…"), so a request
// signed for another relay can't be replayed here. Set it to the public host name
// (RELAY_NAME=relay.example.net): taken from the request's Host header otherwise, which a
// dishonest relay could set to its own name, so binding only protects when it's configured.
const RELAY_NAME = String(process.env.RELAY_NAME || '').trim().toLowerCase();
// Requests from apps that don't bind yet (no "v": 2). Turn off once every app is updated.
const ALLOW_UNBOUND = process.env.RELAY_REQUIRE_BOUND !== '1';
const relayNameFor = req => RELAY_NAME || String(req.headers.host || '').trim().toLowerCase();
// The text a request's signature covers: bound to this relay (v2), or unbound while allowed.
function signedText(v, name, text) {
  if (Number(v) === 2) return name ? `dossier relay v2|${name}|${text}` : null;
  return ALLOW_UNBOUND ? text : null;
}
const MAX_MESSAGE = 5 * 1024 * 1024;     // a frame is at most 4 MB plus overhead
const SESSION_TIMEOUT_MS = 15_000;       // host must accept a session within this time
const MAX_PENDING_PER_VAULT = 20;
const MAX_PENDING_TOTAL = 2_000;          // waiting sessions, relay-wide (1 MB each at most)
const MAX_CONNECTIONS_PER_ADDRESS = 50;
const NEW_CONNECTIONS_PER_MINUTE = 120;   // per address
const MAX_BUFFERED_BEFORE_ACCEPT = 1024 * 1024;
const PING_INTERVAL_MS = 25_000;         // keeps Azure / NAT idle timers from closing sockets
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

const hosts = new Map();   // vaultId -> { socket, key }
const pending = new Map(); // sessionId -> { device, vault, buffer, size, peer, timer, done }
const waitingFor = new Map(); // vaultId -> sessions waiting for its HQ
const openFrom = new Map();   // address -> open WebSockets

// WebSockets per address: a cap on open ones, and on how fast new ones come.
function connectionAllowed(req) {
  const address = addressOf(req);
  if ((openFrom.get(address) || 0) >= MAX_CONNECTIONS_PER_ADDRESS) return false;
  if (!withinLimit(address, 'connect', NEW_CONNECTIONS_PER_MINUTE)) return false;
  openFrom.set(address, (openFrom.get(address) || 0) + 1);
  req.dossierAddress = address;
  return true;
}
function connectionClosed(address) {
  const left = (openFrom.get(address) || 1) - 1;
  if (left > 0) openFrom.set(address, left); else openFrom.delete(address);
}

const log = (...args) => console.log(new Date().toISOString(), ...args);

// ── Privacy policy page (/privacy) ─────────────────────────────────────────────────────────────
// privacy.html is filled in once at start-up from two app settings, so each relay operator
// publishes their own name and contact: POLICY_OPERATOR (a person or organisation; NexomCore when unset) and
// POLICY_CONTACT (an email address or a https:// link; Dossier's business@nexomcore.com when unset).
const escapeHTML = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
function privacyPage() {
  let page;
  try { page = fs.readFileSync(new URL('./privacy.html', import.meta.url), 'utf8'); } catch { return null; }
  const operator = escapeHTML((process.env.POLICY_OPERATOR || '').trim() || 'NexomCore');
  // Dossier's own contact unless the operator of this relay sets theirs.
  const contact = (process.env.POLICY_CONTACT || '').trim() || 'business@nexomcore.com';
  let contactHTML = 'the contact details on Dossier’s App Store page';
  if (/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(contact)) {
    contactHTML = `<a href="mailto:${escapeHTML(contact)}">${escapeHTML(contact)}</a>`;
  } else if (/^https:\/\/[^\s<>"]+$/.test(contact)) {
    contactHTML = `<a href="${escapeHTML(contact)}">${escapeHTML(contact)}</a>`;
  }
  return page.replaceAll('{{OPERATOR}}', operator).replaceAll('{{CONTACT}}', contactHTML);
}
const PRIVACY_PAGE = privacyPage();
// NexomCore's own relay (neither setting set) sends /privacy to the policy on Dossier's website,
// the one the store listings link to, so there's a single copy to keep up to date. A relay run by
// someone else serves privacy.html with their name and contact.
const PRIVACY_REDIRECT = (process.env.POLICY_OPERATOR || '').trim() || (process.env.POLICY_CONTACT || '').trim()
  ? null
  : 'https://www.nexomcore.com/dossier/privacy';
const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'strict-transport-security': 'max-age=31536000',
  'cache-control': 'public, max-age=3600',
};

// ── Push notifications (optional) ──────────────────────────────────────────────────────────────
// A host may ask the relay to wake its agents' devices. The relay only ever sends one of a few
// fixed, generic alerts ("New message"); message contents and agent names never leave the Mac.
// The APNs key comes from Azure Key Vault through the APNS_KEY app setting and stays in memory.
// Android phones are woken through Firebase Cloud Messaging: its service account (the JSON file
// from the Firebase console) comes the same way, through FCM_SERVICE_ACCOUNT. Android pushes carry
// only the alert's kind; the app shows the same fixed text.
const APNS = {
  key: (process.env.APNS_KEY || '').trim(),
  keyId: process.env.APNS_KEY_ID || '',
  teamId: process.env.APNS_TEAM_ID || '',
  topic: process.env.APNS_TOPIC || '',
};
const apnsEnabled = Boolean(APNS.key.includes('PRIVATE KEY') && APNS.keyId && APNS.teamId && APNS.topic);
const FCM = (() => {
  try {
    const account = JSON.parse(process.env.FCM_SERVICE_ACCOUNT || '');
    if (!account.project_id || !account.client_email || !String(account.private_key).includes('PRIVATE KEY')) return null;
    return {
      project: account.project_id, email: account.client_email, key: account.private_key,
      // Only for tests: Google's addresses by default.
      tokenURL: process.env.FCM_TOKEN_URL || 'https://oauth2.googleapis.com/token',
      sendURL: process.env.FCM_SEND_URL || 'https://fcm.googleapis.com',
    };
  } catch { return null; }
})();
const pushEnabled = apnsEnabled || Boolean(FCM);
// Apple's device tokens are hex; Firebase's are "<instance>:<token>" in URL-safe Base64.
const APNS_TOKEN = /^[0-9a-f]{64,200}$/;
const FCM_TOKEN = /^[A-Za-z0-9_-]{8,256}:[A-Za-z0-9_-]{20,4096}$/;
const isPushToken = t => typeof t === 'string' && (APNS_TOKEN.test(t) || FCM_TOKEN.test(t));
const PUSH_PER_MINUTE = 120;             // per vault
const MAX_TARGETS = 100;
const ALERTS = {
  message: { title: 'Dossier', body: 'New message' },
  broadcast: { title: 'Dossier', body: 'New broadcast from HQ' },
  urgent: { title: 'Urgent from HQ', body: 'Open Dossier to read it.' },
  test: { title: 'Dossier', body: 'Notifications are working.' },
  sos: { title: 'Dossier', body: 'Urgent: open Dossier now.' },
};

let jwtCache = { token: '', at: 0 };
function apnsJWT() {
  const now = Math.floor(Date.now() / 1000);
  if (jwtCache.token && now - jwtCache.at < 45 * 60) return jwtCache.token;
  const enc = obj => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const unsigned = `${enc({ alg: 'ES256', kid: APNS.keyId })}.${enc({ iss: APNS.teamId, iat: now })}`;
  const sig = crypto.sign('sha256', Buffer.from(unsigned), { key: APNS.key, dsaEncoding: 'ieee-p1363' });
  jwtCache = { token: `${unsigned}.${sig.toString('base64url')}`, at: now };
  return jwtCache.token;
}

const apnsSessions = {};
function apnsSession(sandbox) {
  const origin = process.env.APNS_URL || (sandbox ? 'https://api.sandbox.push.apple.com' : 'https://api.push.apple.com'); // APNS_URL: tests
  let session = apnsSessions[origin];
  if (!session || session.closed || session.destroyed) {
    session = http2.connect(origin);
    session.on('error', () => {});
    session.on('close', () => { if (apnsSessions[origin] === session) delete apnsSessions[origin]; });
    session.setTimeout(10 * 60_000, () => session.close());
    apnsSessions[origin] = session;
  }
  return session;
}

// Resolves to the APNs status code (200 = delivered to Apple) and reason.
// `badge`, optional: the unread count HQ wants on the app icon (a number only, never content).
function sendApns(token, sandbox, kind, badge) {
  return new Promise(resolve => {
    const aps = { alert: ALERTS[kind], sound: 'default', 'thread-id': kind === 'message' ? 'messages' : kind === 'test' ? 'test' : kind === 'sos' ? 'sos' : 'broadcast' };
    if (Number.isInteger(badge) && badge >= 0 && badge <= 9999) aps.badge = badge;
    if (kind === 'sos') aps['interruption-level'] = 'time-sensitive';
    let req;
    try {
      req = apnsSession(sandbox).request({
        ':method': 'POST',
        ':path': `/3/device/${token}`,
        authorization: `bearer ${apnsJWT()}`,
        'apns-topic': APNS.topic,
        'apns-push-type': 'alert',
        'apns-priority': '10',
        'apns-expiration': String(Math.floor(Date.now() / 1000) + 86_400),
      });
    } catch {
      return resolve({ status: 0 });
    }
    let status = 0, body = '';
    req.setTimeout(10_000, () => req.close());
    req.on('response', headers => { status = headers[':status']; });
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      let reason = '';
      try { reason = JSON.parse(body).reason || ''; } catch {}
      resolve({ status, reason });
    });
    req.on('error', () => resolve({ status: 0 }));
    req.end(JSON.stringify({ aps }));
  });
}

// Firebase: a short-lived access token from the service account (RS256), kept for 50 minutes.
let fcmAccess = { token: '', until: 0 };
let fcmAccessPending = null; // pushes at the same moment share one request
function fcmAccessToken() {
  if (fcmAccess.token && Date.now() / 1000 < fcmAccess.until) return Promise.resolve(fcmAccess.token);
  fcmAccessPending ||= fetchFcmAccess().finally(() => { fcmAccessPending = null; });
  return fcmAccessPending;
}
async function fetchFcmAccess() {
  const now = Math.floor(Date.now() / 1000);
  const enc = obj => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const unsigned = `${enc({ alg: 'RS256', typ: 'JWT' })}.${enc({
    iss: FCM.email, scope: 'https://www.googleapis.com/auth/firebase.messaging', aud: FCM.tokenURL, iat: now, exp: now + 3600,
  })}`;
  const sig = crypto.sign('sha256', Buffer.from(unsigned), FCM.key).toString('base64url');
  const res = await fetch(FCM.tokenURL, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${unsigned}.${sig}` }),
    signal: AbortSignal.timeout(10_000),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.access_token) throw new Error(`fcm auth ${res.status}`);
  fcmAccess = { token: body.access_token, until: now + Math.min(Number(body.expires_in) || 3600, 3600) - 600 };
  return fcmAccess.token;
}

// The same answers as Apple's: 200 delivered, or `Unregistered` when the token no longer works.
// Data only, high priority (SOS and messages shouldn't wait for the phone to wake on its own);
// ordinary messages collapse into one, so a busy conversation doesn't pile up wake-ups.
async function sendFcm(token, kind) {
  try {
    const message = {
      token,
      data: { kind },
      android: { priority: 'HIGH', ttl: '86400s', ...(kind === 'message' || kind === 'broadcast' ? { collapse_key: kind } : {}) },
    };
    const res = await fetch(`${FCM.sendURL}/v1/projects/${encodeURIComponent(FCM.project)}/messages:send`, {
      method: 'POST',
      headers: { authorization: `Bearer ${await fcmAccessToken()}`, 'content-type': 'application/json' },
      body: JSON.stringify({ message }),
      signal: AbortSignal.timeout(10_000),
    });
    if (res.ok) return { status: 200 };
    const error = (await res.json().catch(() => ({}))).error || {};
    if (res.status === 401) fcmAccess = { token: '', until: 0 };
    const code = (error.details || []).map(d => d.errorCode).find(Boolean) || error.status || '';
    // A token from an app that was removed, or from another Firebase project.
    if (code === 'UNREGISTERED' || code === 'SENDER_ID_MISMATCH') return { status: 410, reason: 'Unregistered' };
    return { status: res.status, reason: code };
  } catch (e) {
    return { status: 0, reason: e.message };
  }
}

// Wakes a device through Apple or Firebase, from the token's form.
function sendPush(token, sandbox, kind, badge) {
  if (apnsEnabled && APNS_TOKEN.test(token)) return sendApns(token, sandbox, kind, badge);
  if (FCM && FCM_TOKEN.test(token)) return sendFcm(token, kind);
  return Promise.resolve({ status: 0, reason: 'push off for this phone' });
}

const pushBudget = new Map(); // vaultId -> { minute, count }
async function onPush(ws, vault, msg) {
  if (!pushEnabled || !Object.hasOwn(ALERTS, String(msg.kind)) || !Array.isArray(msg.targets)) {
    return log('push ignored', vault.slice(0, 8), pushEnabled ? 'bad request' : 'push off');
  }
  const minute = Math.floor(Date.now() / 60_000);
  const budget = pushBudget.get(vault);
  const used = budget && budget.minute === minute ? budget.count : 0;
  const targets = msg.targets
    .filter(t => isPushToken(t?.token) && tokenMayBeWoken(t.token))
    .slice(0, Math.min(MAX_TARGETS, PUSH_PER_MINUTE - used));
  pushBudget.set(vault, { minute, count: used + targets.length });
  for (const t of targets) {
    const { status, reason } = await sendPush(t.token, t.sandbox === true, msg.kind, t.badge);
    if (status === 410 || reason === 'BadDeviceToken' || reason === 'Unregistered') {
      ws.send(JSON.stringify({ type: 'push-invalid', token: t.token }));
    } else if (status !== 200) {
      log('push failed', vault.slice(0, 8), status, reason);
    }
    if (status === 200) log('push sent', vault.slice(0, 8), msg.kind, FCM_TOKEN.test(t.token) ? 'android' : t.sandbox === true ? 'sandbox' : 'production');
  }
}

const vaultIdFor = rawKey => crypto.createHash('sha256').update(rawKey).digest('base64url');

function verify(rawKey, message, signature) {
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, rawKey]), format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.from(message), key, signature);
  } catch {
    return false;
  }
}

// ── Mailboxes ──────────────────────────────────────────────────────────────────────────────────
//
// Every request is signed with Ed25519 over a string that names the action, a timestamp, a
// single-use nonce and the request's content, so a captured request can't be replayed or altered.
// Apps from 27 Nov 2026 sign "dossier relay v2|<this relay's name>|<text>" and send "v": 2.
//   deposit  "deposit|<ts>|<nonce>|<to>|<sha256(blob)>|<wake or ->"   signed by the sender (from)
//   collect  "collect|<ts>|<nonce>|<push or ->|<allow or ->"           signed by the owner
//   ack      "ack|<ts>|<nonce>|<ids,comma,separated>"                  signed by the owner
// The owner tells the relay which senders may write to its mailbox (the other agents' mailbox
// keys, which only HQ hands out). Deposits from anyone else are refused, each sender has its own
// quota, and a full mailbox drops the oldest message of the sender with the most waiting.
const MAILBOX_TTL_MS = 30 * 24 * 3600_000;
// Where mailboxes and files are kept (2.0): a folder that survives restarts (on Azure App Service,
// under /home). Unset: memory only, as before, and no file store.
const DATA = String(process.env.RELAY_DATA || '').trim();
const MAILBOX_MAX_ITEMS = 200;
const MAILBOX_MAX_PER_SENDER = 50;
const MAILBOX_MAX_ALLOWED = 500;
const MAILBOX_ITEM_MAX = 96 * 1024;        // one sealed message (base64)
const MAILBOX_TOTAL_MAX = Number(process.env.RELAY_MAILBOX_BYTES || (DATA ? 4 * 1024 ** 3 : 64 * 1024 * 1024));
const MAILBOX_DEPOSITS_PER_MINUTE = 60;
const MAILBOX_SENDER_PER_MINUTE = 20;
const MAILBOX_PUSH_PER_MINUTE = 20;
const SIGNATURE_WINDOW_S = 300;
const NONCES_MAX = 200_000;
const MAILBOX_BYTES_MAX = 4 * 1024 * 1024; // one mailbox, so a few can't fill the relay
const MAILBOX_IDLE_MS = 30 * 86_400_000;   // a mailbox nobody collected for 30 days goes
// 2.0: one that registered contacts' tokens is kept a year (its messages still go after 30 days),
// so someone away from their phone for a while doesn't look to their contacts as if they'd left.
const MAILBOX_TOKENS_IDLE_MS = 365 * 86_400_000;
// Contacts (2.0): what waits for one mailbox. Over these the relay refuses ("mailbox full") and
// the sender's phone keeps the message and sends it later, so nothing is ever dropped.
const CONTACT_PER_SENDER = Number(process.env.RELAY_CONTACT_PER_SENDER || 500);
const CONTACT_BYTES_PER_SENDER = Number(process.env.RELAY_CONTACT_SENDER_BYTES || 16 * 1024 * 1024);
const CONTACT_MAILBOX_ITEMS = Number(process.env.RELAY_CONTACT_MAILBOX_ITEMS || 2_000);
const CONTACT_MAILBOX_BYTES = Number(process.env.RELAY_CONTACT_MAILBOX_BYTES || 64 * 1024 * 1024);
const CONTACT_SENDER_PER_MINUTE = Number(process.env.RELAY_CONTACT_SENDER_PER_MINUTE || 60);
const NONCES_PER_KEY = 2_000;
const MAILBOX_REQUESTS_PER_MINUTE = 120;   // per address
const NEW_MAILBOXES_PER_HOUR = 20;         // per address
const mailboxes = new Map(); // mailboxId -> { items: [{ id, at, blob, size, from }], bytes, push, allow, tokens, deposits, pushes, senders, collected }
// A sender known by its deposit token (2.0) is "t:<SHA-256 of the token>" among `from`s.
const TOKEN_SENDER = 't:';
const nonces = new Map();    // canonical key -> Map(nonce -> expiry ms)
let nonceCount = 0;
let mailboxBytes = 0;

const mailboxFor = id => {
  let box = mailboxes.get(id);
  if (!box) {
    box = { items: [], bytes: 0, push: null, allow: null, tokens: null, muted: null, deposits: { minute: 0, count: 0 }, pushes: { minute: 0, count: 0 }, senders: new Map(), collected: Date.now() };
    mailboxes.set(id, box);
  }
  return box;
};
const counted = (bucket, limit) => {
  const minute = Math.floor(Date.now() / 60_000);
  if (bucket.minute !== minute) { bucket.minute = minute; bucket.count = 0; }
  if (bucket.count >= limit) return false;
  bucket.count += 1;
  return true;
};
function dropItem(box, index, boxId) {
  const item = box.items[index];
  mailboxBytes -= item.size;
  box.bytes -= item.size;
  box.items.splice(index, 1);
  if (DATA && boxId) fs.rm(itemPath(boxId, item), { force: true }, () => {});
}

// ── Kept on disk (RELAY_DATA) ──────────────────────────────────────────────────────────────────
//
// <DATA>/mailboxes/<mailbox ID>/meta.json   push token, allowed senders, deposit token hashes
// <DATA>/mailboxes/<mailbox ID>/<ms>-<item ID>-<sender>  one sealed message (as deposited);
//   the sender is "k<its key>" or "t<its deposit token's hash>", so quotas and blocking survive a restart
// <DATA>/files/<file ID>, <file ID>.json     a sealed file and its fetch hash, size and time
// Everything in them is sealed end to end already; Azure encrypts the disk as well.
const boxDir = id => `${DATA}/mailboxes/${id}`;
const senderTag = from => (from.startsWith(TOKEN_SENDER) ? 't' + from.slice(TOKEN_SENDER.length) : 'k' + from);
const itemPath = (boxId, item) => `${boxDir(boxId)}/${item.at}-${item.id}-${senderTag(item.from)}`;
function writeAtomic(path, data) {
  const temp = `${path}.${crypto.randomBytes(6).toString('hex')}.part`;
  fs.writeFileSync(temp, data);
  fs.renameSync(temp, path);
}
function saveMeta(id, box) {
  if (!DATA) return;
  try {
    fs.mkdirSync(boxDir(id), { recursive: true });
    writeAtomic(`${boxDir(id)}/meta.json`, JSON.stringify({
      push: box.push, allow: box.allow ? [...box.allow] : null, tokens: box.tokens ? [...box.tokens] : null, muted: box.muted?.size ? [...box.muted] : undefined, collected: box.collected, collectTs: box.collectTs || undefined,
    }));
  } catch (e) { log('mailbox meta not saved', String(e)); }
}
function saveItem(id, item) {
  fs.mkdirSync(boxDir(id), { recursive: true });
  writeAtomic(itemPath(id, item), item.blob);
}
function loadMailboxes() {
  if (!DATA) return;
  const root = `${DATA}/mailboxes`;
  fs.mkdirSync(root, { recursive: true });
  for (const id of fs.readdirSync(root)) {
    if (!MAILBOX_ID.test(id)) continue;
    let meta = null;
    try { meta = JSON.parse(fs.readFileSync(`${root}/${id}/meta.json`, 'utf8')); } catch {}
    if (!meta) { fs.rmSync(`${root}/${id}`, { recursive: true, force: true }); continue; }
    const box = mailboxFor(id);
    box.push = meta.push || null;
    box.allow = Array.isArray(meta.allow) ? new Set(meta.allow) : null;
    box.tokens = Array.isArray(meta.tokens) ? new Set(meta.tokens) : null;
    box.muted = Array.isArray(meta.muted) ? new Set(meta.muted) : null;
    box.collected = Number(meta.collected) || Date.now();
    box.collectTs = Number(meta.collectTs) || 0;
    for (const name of fs.readdirSync(`${root}/${id}`).sort()) {
      const m = /^(\d+)-([A-Za-z0-9_-]{16})-([kt])([A-Za-z0-9_-]{43})$/.exec(name);
      if (!m) { if (name.endsWith('.part')) fs.rmSync(`${root}/${id}/${name}`, { force: true }); continue; }
      const size = fs.statSync(`${root}/${id}/${name}`).size;
      box.items.push({ id: m[2], at: Number(m[1]), blob: null, size, from: m[3] === 't' ? TOKEN_SENDER + m[4] : m[4] });
      box.bytes += size;
      mailboxBytes += size;
    }
  }
  log(`mailboxes loaded from disk: ${mailboxes.size}`);
}
const blobOf = (boxId, item) => item.blob ?? fs.readFileSync(itemPath(boxId, item), 'utf8');

// ── Closed mailboxes (Dossier erased on a phone) ───────────────────────────────────────────────
//
// Its owner closes a mailbox (POST /mailbox/close, signed by the mailbox's key): what waits for it
// goes (messages, files, push token, contacts' token hashes), and contacts writing to it are told
// "closed" (403, `closed: true`) instead of their messages piling up unread. Only the mailbox's ID
// stays, for as long as an idle mailbox with contacts would have; the relay knew it already. The
// same key collecting again (a backup restored on a new phone) opens it again, if that collect
// was signed after the close (one in flight, or replayed, never does).
// The mark keeps the close's time and the contacts' token hashes it had (already here): only those
// contacts are told "closed"; anyone else hears what an unknown mailbox answers.
//   <DATA>/closed/<mailbox ID>   {"until": ms, "ts": the close's signed time (s), "tokens": [hash]}
const CLOSED_KEEP_MS = MAILBOX_TOKENS_IDLE_MS;
const CLOSED_MAX = Number(process.env.RELAY_CLOSED_MAX || 200_000);
const closedBoxes = new Map(); // mailboxId -> { until (ms), ts (s), tokens: Set }
const closedPath = id => `${DATA}/closed/${id}`;
function markClosed(id, ts, tokens) {
  // Full: the mark ending first goes (never one for this ID, which is only renewed).
  if (!closedBoxes.has(id) && closedBoxes.size >= CLOSED_MAX) {
    let first = null, firstUntil = Infinity;
    for (const [other, mark] of closedBoxes) if (mark.until < firstUntil) { first = other; firstUntil = mark.until; }
    if (first) unmarkClosed(first);
  }
  const mark = { until: Date.now() + CLOSED_KEEP_MS, ts, tokens: new Set(tokens) };
  closedBoxes.set(id, mark);
  if (!DATA) return;
  try {
    fs.mkdirSync(`${DATA}/closed`, { recursive: true });
    writeAtomic(closedPath(id), JSON.stringify({ until: mark.until, ts, tokens: [...mark.tokens] }));
  } catch (e) { log('closed mailbox not saved', String(e)); }
}
function unmarkClosed(id) {
  if (!closedBoxes.delete(id)) return;
  if (DATA) try { fs.rmSync(closedPath(id), { force: true }); } catch (e) { log('closed mark not removed', String(e)); }
}
function loadClosed() {
  if (!DATA) return;
  fs.mkdirSync(`${DATA}/closed`, { recursive: true });
  for (const id of fs.readdirSync(`${DATA}/closed`)) {
    let mark = null;
    try { mark = JSON.parse(fs.readFileSync(`${DATA}/closed/${id}`, 'utf8')); } catch {}
    if (MAILBOX_ID.test(id) && mark && Number(mark.until) > Date.now()) {
      closedBoxes.set(id, { until: Number(mark.until), ts: Number(mark.ts) || 0, tokens: new Set(Array.isArray(mark.tokens) ? mark.tokens.map(String) : []) });
    } else {
      fs.rmSync(`${DATA}/closed/${id}`, { force: true });
    }
  }
}
// "closed" for a contact whose token it took when it closed; nothing for anyone else.
const closedFor = (to, tokenHash) => !mailboxes.has(to) && closedBoxes.get(to)?.tokens.has(tokenHash) === true;
// Everything kept for it goes, at once (on disk too: a collect may open it again right after).
// The mark is kept first, and the request is always answered, whatever the disk does.
function closeMailbox(id, ts) {
  const box = mailboxes.get(id);
  if (!box) return;
  markClosed(id, ts, box.tokens || []);
  mailboxes.delete(id);
  try {
    while (box.items.length) dropItem(box, 0, id);
    for (const [fileId, file] of files) if (file.to === id) dropFile(fileId);
    if (DATA) fs.rmSync(boxDir(id), { recursive: true, force: true });
  } catch (e) { log('closed mailbox not all deleted', String(e)); }
}
// On a timer, not per request: expired messages, idle mailboxes, used nonces, old counters.
function purgeMailboxes() {
  const now = Date.now();
  const cutoff = now - MAILBOX_TTL_MS;
  for (const [id, box] of mailboxes) {
    while (box.items.length && box.items[0].at < cutoff) dropItem(box, 0, id);
    const idle = now - box.collected > (box.tokens ? MAILBOX_TOKENS_IDLE_MS : MAILBOX_IDLE_MS);
    if ((!box.items.length && !box.push && !box.allow && !box.tokens) || idle) {
      while (box.items.length) dropItem(box, 0, id);
      mailboxes.delete(id);
      for (const [fileId, file] of files) if (file.to === id) dropFile(fileId);
      if (DATA) fs.rm(boxDir(id), { recursive: true, force: true }, () => {});
    }
  }
  for (const [id, mark] of closedBoxes) if (mark.until < now) unmarkClosed(id);
  for (const [key, seen] of nonces) {
    for (const [nonce, expiry] of seen) if (expiry < now) { seen.delete(nonce); nonceCount -= 1; }
    if (!seen.size) nonces.delete(key);
  }
  const minute = Math.floor(now / 60_000);
  for (const [k, b] of perAddress) if (b.minute < minute - 60) perAddress.delete(k);
  for (const [k, b] of gifSearches) if (b.minute < minute - 5) gifSearches.delete(k);
  for (const [k, b] of tokenWakes) if (b.hour < Math.floor(now / 3_600_000)) tokenWakes.delete(k);
  for (const [slot, invite] of invites) if (invite.expires < now) dropInvite(slot);
  for (const [k, b] of inviteOpens) if (b.hour < Math.floor(now / 3_600_000)) inviteOpens.delete(k);
  if (now - reportsPurged > 3_600_000) { reportsPurged = now; purgeReports(now); }
  purgeFiles(now);
}
setInterval(purgeMailboxes, 30_000).unref();

const b64url = s => { try { return Buffer.from(String(s || ''), 'base64url'); } catch { return Buffer.alloc(0); } };
const sha256 = s => crypto.createHash('sha256').update(s).digest('base64url');

// A fresh, never-seen signature by `keyText` (base64url Ed25519 public key) over `message`.
function signedBy(keyText, body, text) {
  const message = signedText(body.v, body.relayName, text);
  if (message === null) return false;
  // Only the canonical form: other spellings of the same key would dodge the replay check.
  if (!KEY_TEXT.test(keyText)) return false;
  const key = b64url(keyText);
  const ts = Number(body.ts);
  const nonce = String(body.nonce || '');
  if (key.length !== 32 || key.toString('base64url') !== keyText) return false;
  if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > SIGNATURE_WINDOW_S) return false;
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(nonce)) return false;
  let seen = nonces.get(keyText);
  if (seen?.has(nonce)) return false;
  if (!verify(key, message, b64url(body.sig))) return false;
  if (!seen) { seen = new Map(); nonces.set(keyText, seen); }
  // A key that sends too many keeps only its newest: one key can't crowd out the others.
  if (seen.size >= NONCES_PER_KEY) { seen.delete(seen.keys().next().value); nonceCount -= 1; }
  // Relay-wide, the oldest go first; never refuse everyone (the time window still stops old replays).
  while (nonceCount >= NONCES_MAX) {
    const [oldestKey, oldest] = nonces.entries().next().value;
    oldest.delete(oldest.keys().next().value);
    nonceCount -= 1;
    if (!oldest.size) nonces.delete(oldestKey);
  }
  seen.set(nonce, Date.now() + 2 * SIGNATURE_WINDOW_S * 1000);
  nonceCount += 1;
  return true;
}

// The owner proves it holds the key the mailbox is named after; returns the mailbox ID.
function owner(body, message) {
  const keyText = String(body.key || '');
  return signedBy(keyText, body, message) ? vaultIdFor(b64url(keyText)) : null;
}

// Requests from one address (Azure puts the caller's address last in X-Forwarded-For).
const perAddress = new Map(); // address|what -> { minute, count }
function addressOf(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  const raw = forwarded.length ? forwarded[forwarded.length - 1] : req.socket.remoteAddress || '?';
  const address = raw.replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1').replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1');
  return address.includes(':') ? ipv6Prefix(address) : address;
}
// An IPv6 address's /64 (one home or phone gets a whole /64, so limits count it as one).
function ipv6Prefix(text) {
  const bare = text.replace(/^\[|\](:\d+)?$/g, '').split('%')[0];
  const [head, tail] = bare.split('::');
  const left = head ? head.split(':') : [];
  const right = tail === undefined ? [] : tail ? tail.split(':') : [];
  const groups = tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  return `${groups.slice(0, 4).map(g => (parseInt(g, 16) || 0).toString(16)).join(':')}::/64`;
}
function withinLimit(address, what, limit, perMs = 60_000) {
  const key = `${address}|${what}`;
  const slot = Math.floor(Date.now() / perMs);
  let b = perAddress.get(key);
  if (!b || b.minute !== slot) { b = { minute: slot, count: 0 }; perAddress.set(key, b); }
  if (b.count >= limit) return false;
  b.count += 1;
  return true;
}

// Wake-ups per phone, whoever asks: at most a few an hour each, and a ceiling overall.
const tokenWakes = new Map(); // token -> { hour, count }
const PUSHES_PER_TOKEN_PER_HOUR = 60;
const PUSHES_PER_MINUTE_TOTAL = 3_000;
let pushMinute = { minute: 0, count: 0 };
function tokenMayBeWoken(token) {
  const hour = Math.floor(Date.now() / 3_600_000);
  let b = tokenWakes.get(token);
  if (!b || b.hour !== hour) { b = { hour, count: 0 }; tokenWakes.set(token, b); }
  if (b.count >= PUSHES_PER_TOKEN_PER_HOUR || !counted(pushMinute, PUSHES_PER_MINUTE_TOTAL)) return false;
  b.count += 1;
  return true;
}

const URGENT_PER_CONTACT_PER_HOUR = Number(process.env.RELAY_URGENT_PER_CONTACT || 3);
const urgentWakes = new Map(); // mailbox|sender -> { hour, count }
function urgentMayWake(to, from) {
  const hour = Math.floor(Date.now() / 3_600_000), k = `${to}|${from}`;
  let b = urgentWakes.get(k);
  if (!b || b.hour !== hour) { b = { hour, count: 0 }; urgentWakes.set(k, b); }
  if (urgentWakes.size > 100_000) for (const [key, v] of urgentWakes) if (v.hour !== hour) urgentWakes.delete(key);
  return ++b.count <= URGENT_PER_CONTACT_PER_HOUR;
}

const MAILBOX_ID = /^[A-Za-z0-9_-]{43}$/;
const KEY_TEXT = /^[A-Za-z0-9_-]{43}$/;
function onMailbox(path, body, address, name) {
  if (!withinLimit(address, 'mailbox', MAILBOX_REQUESTS_PER_MINUTE)) return [429, { error: 'slow down' }];
  // What the signature is checked against: this relay's name, never one the request brings.
  body.relayName = name;
  if (path === '/mailbox/deposit') {
    const to = String(body.to || '');
    const blob = String(body.blob || '');
    const wakeText = body.wake === 'urgent' || body.wake === 'message' ? body.wake : '-';
    // A contact (2.0) brings a deposit token instead of a signature: the token is the permission.
    const token = body.token === undefined ? null : b64url(body.token);
    const from = token ? TOKEN_SENDER + sha256(token) : String(body.from || '');
    if (!MAILBOX_ID.test(to) || !blob || blob.length > MAILBOX_ITEM_MAX) return [400, { error: 'bad deposit' }];
    if (token ? token.length !== 32 || token.toString('base64url') !== body.token : !KEY_TEXT.test(from)) return [400, { error: 'bad deposit' }];
    const box = mailboxes.get(to);
    // Only senders the owner allowed (checked before the signature, so strangers cost nothing).
    if (token) {
      // Unknown here (never collected, or gone): not a refusal. The sender keeps it and tries
      // again; only a token the owner left out means it removed or blocked that contact.
      // Closed by its owner (Dossier erased there): told so, so the sender stops waiting for it.
      if (closedFor(to, from.slice(TOKEN_SENDER.length))) return [403, { error: 'mailbox closed', closed: true }];
      if (!box || !box.tokens) return [410, { error: 'no such mailbox' }];
      if (!box.tokens.has(from.slice(TOKEN_SENDER.length))) return [403, { error: 'not allowed' }];
    } else {
      if (!box || !box.allow || !box.allow.has(from)) return [403, { error: 'not allowed' }];
      if (!signedBy(from, body, `deposit|${body.ts}|${body.nonce}|${to}|${sha256(blob)}|${wakeText}`)) return [403, { error: 'not allowed' }];
    }
    if (mailboxBytes + blob.length > MAILBOX_TOTAL_MAX) return [507, { error: 'relay full' }];
    if (token) {
      // A contact's message is never dropped: over the limits it's refused, and the sender
      // keeps it and tries again after the owner has collected.
      let mine = 0, mineBytes = 0;
      for (const i of box.items) if (i.from === from) { mine += 1; mineBytes += i.size; }
      if (mine >= CONTACT_PER_SENDER || mineBytes + blob.length > CONTACT_BYTES_PER_SENDER
        || box.items.length >= CONTACT_MAILBOX_ITEMS || box.bytes + blob.length > CONTACT_MAILBOX_BYTES) {
        return [507, { error: 'mailbox full' }];
      }
    } else {
      // This mailbox's share: its oldest messages make room.
      while (box.items.length && box.bytes + blob.length > MAILBOX_BYTES_MAX) dropItem(box, 0, to);
    }
    let sender = box.senders.get(from);
    if (!sender) { sender = { minute: 0, count: 0 }; box.senders.set(from, sender); }
    const perMinute = token ? Math.max(CONTACT_SENDER_PER_MINUTE, MAILBOX_SENDER_PER_MINUTE) : MAILBOX_SENDER_PER_MINUTE;
    if (!counted(box.deposits, Math.max(MAILBOX_DEPOSITS_PER_MINUTE, perMinute)) || !counted(sender, perMinute)) return [429, { error: 'slow down' }];
    // This sender's own quota, then the mailbox's: the busiest sender loses its oldest message.
    const mine = token ? 0 : box.items.filter(i => i.from === from).length;
    if (mine >= MAILBOX_MAX_PER_SENDER) dropItem(box, box.items.findIndex(i => i.from === from), to);
    if (!token && box.items.length >= MAILBOX_MAX_ITEMS) {
      const counts = new Map();
      for (const i of box.items) counts.set(i.from, (counts.get(i.from) || 0) + 1);
      const busiest = [...counts.entries()].sort((a, b) => b[1] - a[1])[0][0];
      dropItem(box, box.items.findIndex(i => i.from === busiest), to);
    }
    const id = crypto.randomBytes(12).toString('base64url');
    const item = { id, at: Date.now(), blob, size: blob.length, from };
    if (DATA) {
      try { saveItem(to, item); } catch (e) { log('mailbox item not saved', String(e)); return [507, { error: 'relay full' }]; }
      item.blob = null; // read from disk when collected
    }
    box.items.push(item);
    mailboxBytes += blob.length;
    box.bytes += blob.length;
    item.silent = wakeText === '-'; // a hidden notice: not counted below
    // A contact its owner muted: counted, but no notification (an SOS always gets through).
    const muted = wakeText === 'message' && token && box.muted?.has(from.slice(TOKEN_SENDER.length));
    // Urgent (an SOS) always wakes, so a few per contact an hour: the relay can't tell a real SOS
    // from a contact abusing the flag to get round Mute. Over that, it's kept but wakes nobody.
    const urgent = wakeText === 'urgent' && (!token || urgentMayWake(to, from));
    const wake = urgent ? 'sos' : wakeText === 'message' && !muted ? 'message' : null;
    if (wake && pushEnabled && box.push && counted(box.pushes, MAILBOX_PUSH_PER_MINUTE) && tokenMayBeWoken(box.push.token)) {
      // On an iPhone's icon: how many wait here (a number only, which the relay knows anyway).
      sendPush(box.push.token, box.push.sandbox, wake, box.items.filter(i => !i.silent).length).then(({ status, reason }) => {
        if (status === 410 || reason === 'BadDeviceToken' || reason === 'Unregistered') box.push = null;
      });
    }
    log('mailbox deposit', to.slice(0, 8), wake || '');
    return [200, { ok: true }];
  }
  if (path === '/mailbox/collect') {
    const token = body.push?.token;
    const push = body.push && isPushToken(token)
      ? `${token}:${body.push.sandbox === true ? 1 : 0}` : '-';
    const allow = Array.isArray(body.allow) ? body.allow.map(String).filter(k => KEY_TEXT.test(k)) : null;
    if (allow && allow.length > MAILBOX_MAX_ALLOWED) return [400, { error: 'too many senders' }];
    const allowText = allow ? [...allow].sort().join(',') : '-';
    // 2.0: the SHA-256 of each contact's deposit token (signed too, only when sent: 1.x apps don't).
    const tokens = Array.isArray(body.tokens) ? body.tokens.map(String).filter(k => KEY_TEXT.test(k)) : null;
    if (tokens && tokens.length > MAILBOX_MAX_ALLOWED) return [400, { error: 'too many senders' }];
    const tokensText = tokens ? `|${[...tokens].sort().join(',')}` : '';
    const id = owner(body, `collect|${body.ts}|${body.nonce}|${push}|${allowText}${tokensText}`);
    if (!id) return [403, { error: 'not allowed' }];
    if (!mailboxes.has(id) && !withinLimit(address, 'new-mailbox', NEW_MAILBOXES_PER_HOUR, 3_600_000)) return [429, { error: 'slow down' }];
    // Closed: only a collect signed after the close opens it again (its owner is back, from a
    // restored backup); one signed before (in flight, or replayed) never does.
    const mark = closedBoxes.get(id);
    if (mark && !mailboxes.has(id)) {
      if (Number(body.ts) <= mark.ts) return [403, { error: 'mailbox closed', closed: true }];
      unmarkClosed(id);
    }
    const box = mailboxFor(id);
    box.collected = Date.now();
    // When its owner last collected (signed time): a close signed before it is stale.
    box.collectTs = Math.max(box.collectTs || 0, Number(body.ts) || 0);
    if (push !== '-') box.push = { token, sandbox: body.push.sandbox === true };
    if (allow) {
      box.allow = new Set(allow);
      for (const from of box.senders.keys()) if (!from.startsWith(TOKEN_SENDER) && !box.allow.has(from)) box.senders.delete(from);
      // Messages from senders no longer allowed (e.g. a removed agent) are dropped.
      for (let i = box.items.length - 1; i >= 0; i--) {
        const from = box.items[i].from;
        if (!from.startsWith(TOKEN_SENDER) && !box.allow.has(from)) dropItem(box, i, id);
      }
    }
    if (tokens) {
      // A contact blocked or removed: its token goes, and so does what it left waiting.
      box.tokens = new Set(tokens);
      for (const hash of box.muted || []) if (!box.tokens.has(hash)) box.muted.delete(hash);
      for (const from of box.senders.keys()) if (from.startsWith(TOKEN_SENDER) && !box.tokens.has(from.slice(TOKEN_SENDER.length))) box.senders.delete(from);
      for (let i = box.items.length - 1; i >= 0; i--) {
        const from = box.items[i].from;
        if (from.startsWith(TOKEN_SENDER) && !box.tokens.has(from.slice(TOKEN_SENDER.length))) dropItem(box, i, id);
      }
      // Its files too.
      for (const [fileId, file] of files) if (file.to === id && file.from && !box.tokens.has(file.from)) dropFile(fileId);
    }
    saveMeta(id, box);
    const items = [];
    for (const item of box.items) {
      try { items.push({ id: item.id, blob: blobOf(id, item) }); } catch { /* gone from disk: skipped */ }
    }
    return [200, { items }];
  }
  // Its owner closes it (Dossier erased on that phone): signed by the mailbox's own key, so nobody
  // else can. Fine again and again; a mailbox the relay doesn't have leaves nothing behind.
  if (path === '/mailbox/close') {
    const id = owner(body, `mailbox-close|${body.ts}|${body.nonce}|`);
    if (!id) return [403, { error: 'not allowed' }];
    // As making a mailbox, but only a close that leaves a mark counts (one of a mailbox the relay
    // has): so one address can't fill the relay with closed marks, and a phone behind a shared
    // address is never stopped from closing its own.
    if (mailboxes.has(id) && !withinLimit(address, 'new-mailbox', NEW_MAILBOXES_PER_HOUR, 3_600_000)) return [429, { error: 'slow down' }];
    // Signed before its owner last collected: stale (a replay, or one overtaken), refused.
    if (Number(body.ts) < (mailboxes.get(id)?.collectTs || 0)) return [403, { error: 'not allowed' }];
    closeMailbox(id, Number(body.ts));
    log('mailbox closed', id.slice(0, 8));
    return [200, { ok: true }];
  }
  // The contacts whose messages don't notify the owner: the SHA-256 of each one's deposit token,
  // all of them each time. (Apart from collecting, so an app never depends on it.)
  if (path === '/mailbox/mute') {
    const muted = Array.isArray(body.muted) ? body.muted.map(String) : null;
    if (!muted || muted.length > MAILBOX_MAX_ALLOWED || !muted.every(k => KEY_TEXT.test(k))) return [400, { error: 'bad list' }];
    const id = owner(body, `mute|${body.ts}|${body.nonce}|${[...muted].sort().join(',')}`);
    if (!id) return [403, { error: 'not allowed' }];
    const box = mailboxes.get(id);
    if (!box) return [410, { error: 'no such mailbox' }];
    box.muted = new Set(muted);
    saveMeta(id, box);
    return [200, { ok: true }];
  }
  if (path === '/mailbox/ack') {
    const list = Array.isArray(body.ids) ? body.ids.map(String).slice(0, MAILBOX_MAX_ITEMS) : [];
    const id = owner(body, `ack|${body.ts}|${body.nonce}|${list.join(',')}`);
    if (!id) return [403, { error: 'not allowed' }];
    const box = mailboxes.get(id);
    const ids = new Set(list);
    if (box) for (let i = box.items.length - 1; i >= 0; i--) if (ids.has(box.items[i].id)) dropItem(box, i, id);
    return [200, { ok: true }];
  }
  return [404, { error: 'not found' }];
}

// ── Invite slots (2.0: adding a contact) ──────────────────────────────────────────────────────
//
// The inviter (A) opens a slot under its mailbox key; whoever has the link (B) is its one guest.
// The slot only carries messages both ways: the SPAKE2 messages, then each side's sealed contact
// card (docs/2.0.md § 4). The relay can't read or check them, and keeps nothing once it closes.
//   open   "invite-open|<ts>|<nonce>|<slot>"                 signed by A
//   send   A: "invite-send|<ts>|<nonce>|<slot>|<sha256(blob)>" signed; B: its guest secret
//   fetch  A: "invite-fetch|<ts>|<nonce>|<slot>" signed;      B: its guest secret
//   close  "invite-close|<ts>|<nonce>|<slot>"                 signed by A
// The first guest message must come within a minute of opening (ten for a link invite, which
// travels through another app with its code said on a call: the opener sends `link: true`); the
// exchange then has five minutes. A slot takes one guest only: someone with the link but not the code gets one guess.
const INVITE_ANSWER_MS = 60_000;
const INVITE_LINK_ANSWER_MS = 10 * 60_000;
const INVITE_FINISH_MS = 5 * 60_000;
const INVITE_MESSAGE_MAX = 192 * 1024; // a contact card with its photo (base64)
const INVITE_QUEUE_MAX = 4;
const INVITES_PER_KEY_PER_HOUR = 30;
const INVITES_MAX = 20_000;
const SLOT = /^[A-Za-z0-9_-]{22,43}$/;
const invites = new Map(); // slot -> { owner, expires, guest, toOwner: [], toGuest: [], bytes }
// What waiting invite messages may hold in memory, relay-wide (each slot can queue 8 × 192 KB).
const INVITE_BYTES_MAX = Number(process.env.RELAY_INVITE_BYTES || 32 * 1024 * 1024);
let inviteBytes = 0;
function dropInvite(slot) {
  const invite = invites.get(slot);
  if (!invite) return;
  inviteBytes -= invite.bytes;
  invites.delete(slot);
}
function queueInvite(invite, queue, blob) {
  if (queue.length >= INVITE_QUEUE_MAX) return [429, { error: 'slow down' }];
  if (inviteBytes + blob.length > INVITE_BYTES_MAX) return [503, { error: 'busy' }];
  queue.push(blob);
  invite.bytes += blob.length;
  inviteBytes += blob.length;
  return [200, { ok: true }];
}
function takeInvite(invite, queue) {
  const out = queue.splice(0);
  for (const blob of out) { invite.bytes -= blob.length; inviteBytes -= blob.length; }
  return out;
}
const inviteOpens = new Map(); // owner key -> { hour, count }

function onInvite(path, body, address, name) {
  if (!withinLimit(address, 'mailbox', MAILBOX_REQUESTS_PER_MINUTE)) return [429, { error: 'slow down' }];
  body.relayName = name;
  const slot = String(body.slot || '');
  if (!SLOT.test(slot)) return [400, { error: 'bad slot' }];
  const keyText = String(body.key || '');
  const signed = text => KEY_TEXT.test(keyText) && signedBy(keyText, body, text);
  if (path === '/invite/open') {
    if (!signed(`invite-open|${body.ts}|${body.nonce}|${slot}`)) return [403, { error: 'not allowed' }];
    const hour = Math.floor(Date.now() / 3_600_000);
    let b = inviteOpens.get(keyText);
    if (!b || b.hour !== hour) { b = { hour, count: 0 }; inviteOpens.set(keyText, b); }
    if (b.count >= INVITES_PER_KEY_PER_HOUR || invites.size >= INVITES_MAX) return [429, { error: 'slow down' }];
    if (invites.has(slot)) return [409, { error: 'slot taken' }];
    b.count += 1;
    const expires = Date.now() + (body.link === true ? INVITE_LINK_ANSWER_MS : INVITE_ANSWER_MS);
    invites.set(slot, { owner: keyText, expires, guest: null, toOwner: [], toGuest: [], bytes: 0 });
    return [200, { ok: true, expires }];
  }
  const invite = invites.get(slot);
  if (!invite || invite.expires < Date.now()) { dropInvite(slot); return [410, { error: 'invite gone' }]; }
  const isOwner = body.key !== undefined;
  if (isOwner && keyText !== invite.owner) return [403, { error: 'not allowed' }];
  // The guest: the first to answer chooses a secret; only it may go on.
  const guestHash = body.guest === undefined ? null : sha256(b64url(body.guest));
  const guestOk = () => guestHash !== null && invite.guest === guestHash;
  if (path === '/invite/send') {
    const blob = String(body.blob || '');
    if (!blob || blob.length > INVITE_MESSAGE_MAX) return [400, { error: 'bad message' }];
    if (isOwner) {
      if (!signed(`invite-send|${body.ts}|${body.nonce}|${slot}|${sha256(blob)}`)) return [403, { error: 'not allowed' }];
      return queueInvite(invite, invite.toGuest, blob);
    } else {
      if (b64url(body.guest).length !== 32) return [400, { error: 'bad guest' }];
      if (invite.guest === null) {
        invite.guest = guestHash;
        invite.expires = Date.now() + INVITE_FINISH_MS;
      } else if (!guestOk()) {
        return [409, { error: 'invite taken' }];
      }
      return queueInvite(invite, invite.toOwner, blob);
    }
  }
  if (path === '/invite/fetch') {
    if (isOwner) {
      if (!signed(`invite-fetch|${body.ts}|${body.nonce}|${slot}`)) return [403, { error: 'not allowed' }];
      return [200, { messages: takeInvite(invite, invite.toOwner) }];
    }
    if (!guestOk()) return [403, { error: 'not allowed' }];
    return [200, { messages: takeInvite(invite, invite.toGuest) }];
  }
  if (path === '/invite/close') {
    if (!isOwner || !signed(`invite-close|${body.ts}|${body.nonce}|${slot}`)) return [403, { error: 'not allowed' }];
    dropInvite(slot);
    return [200, { ok: true }];
  }
  return [404, { error: 'not found' }];
}

// ── File store (2.0: files in messages to contacts) ─────────────────────────────────────────────
//
// A sender with a deposit token for a mailbox may leave a sealed file (attachments.rs: already
// sealed end to end). The recipient fetches it once, with the fetch token from the sealed message
// (the relay keeps only its SHA-256); then it's deleted, or after 30 days. Needs RELAY_DATA.
//   POST /files/upload?to=<mailbox>   headers x-deposit-token, x-fetch-hash; body: the sealed file
//   GET  /files/get?id=<file>         header x-fetch-token
const FILE_MAX = 101 * 1024 * 1024; // 100 MB, sealed
const FILES_TOTAL_MAX = Number(process.env.RELAY_FILE_BYTES || 4 * 1024 ** 3);
const FILE_TTL_MS = 30 * 86_400_000;
const FILES_PER_TOKEN_PER_DAY = 200;
// So one sender (or someone with mailboxes of its own) can't fill the store for everyone: what
// waits for one mailbox, and what one address may upload in a day.
const FILES_PER_MAILBOX_MAX = Number(process.env.RELAY_FILE_MAILBOX_BYTES || 500 * 1024 * 1024);
const FILE_BYTES_PER_ADDRESS_PER_DAY = Number(process.env.RELAY_FILE_ADDRESS_BYTES || 2 * 1024 ** 3);
const fileAddressBytes = new Map(); // address -> { day, bytes }
const FILE_ID = /^[A-Za-z0-9_-]{22}$/;
const files = new Map(); // file id -> { hash, size, at, to }
const fileUploads = new Map(); // token hash -> { day, count }
let fileBytes = 0;
const filePath = id => `${DATA}/files/${id}`;

function loadFiles() {
  if (!DATA) return;
  fs.mkdirSync(`${DATA}/files`, { recursive: true });
  for (const name of fs.readdirSync(`${DATA}/files`)) {
    if (name.endsWith('.part')) { fs.rmSync(`${DATA}/files/${name}`, { force: true }); continue; }
    if (!name.endsWith('.json')) continue;
    const id = name.slice(0, -5);
    try {
      const meta = JSON.parse(fs.readFileSync(`${DATA}/files/${name}`, 'utf8'));
      const size = fs.statSync(filePath(id)).size;
      files.set(id, { hash: meta.hash, size, at: meta.at, to: meta.to || null, from: meta.from || null });
      fileBytes += size;
    } catch {
      fs.rmSync(`${DATA}/files/${name}`, { force: true });
      fs.rmSync(filePath(id), { force: true });
    }
  }
}

function dropFile(id) {
  const file = files.get(id);
  if (!file) return;
  files.delete(id);
  fileBytes -= file.size;
  fs.rm(filePath(id), { force: true }, () => {});
  fs.rm(`${filePath(id)}.json`, { force: true }, () => {});
}

function purgeFiles(now) {
  for (const [id, file] of files) if (file.at + FILE_TTL_MS < now) dropFile(id);
  const day = Math.floor(now / 86_400_000);
  for (const [k, b] of fileAddressBytes) if (b.day !== day) fileAddressBytes.delete(k);
  for (const [k, b] of fileUploads) if (b.day !== day) fileUploads.delete(k);
}
const filesWaitingFor = to => { let n = 0; for (const f of files.values()) if (f.to === to) n += f.size; return n; };

function onFileUpload(req, res, url, address) {
  const answer = (status, reply) => { if (!res.headersSent) { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(reply)); } req.resume(); };
  if (!DATA) return answer(503, { error: 'no file store' });
  if (!withinLimit(address, 'files', 30)) return answer(429, { error: 'slow down' });
  const to = url.searchParams.get('to') || '';
  const token = b64url(req.headers['x-deposit-token']);
  const fetchHash = String(req.headers['x-fetch-hash'] || '');
  const length = Number(req.headers['content-length']);
  if (!MAILBOX_ID.test(to) || token.length !== 32 || !KEY_TEXT.test(fetchHash)) return answer(400, { error: 'bad upload' });
  const tokenHash = sha256(token);
  if (!mailboxes.get(to)?.tokens?.has(tokenHash)) return answer(403, closedFor(to, tokenHash) ? { error: 'mailbox closed', closed: true } : { error: 'not allowed' });
  if (!Number.isFinite(length) || length <= 0 || length > FILE_MAX) return answer(413, { error: 'too big' });
  if (fileBytes + length > FILES_TOTAL_MAX) return answer(507, { error: 'relay full' });
  if (filesWaitingFor(to) + length > FILES_PER_MAILBOX_MAX) return answer(507, { error: 'their files are full' });
  const day = Math.floor(Date.now() / 86_400_000);
  let a = fileAddressBytes.get(address);
  if (!a || a.day !== day) { a = { day, bytes: 0 }; fileAddressBytes.set(address, a); }
  if (a.bytes + length > FILE_BYTES_PER_ADDRESS_PER_DAY) return answer(429, { error: 'slow down' });
  let b = fileUploads.get(tokenHash);
  if (!b || b.day !== day) { b = { day, count: 0 }; fileUploads.set(tokenHash, b); }
  if (b.count >= FILES_PER_TOKEN_PER_DAY) return answer(429, { error: 'slow down' });
  b.count += 1;
  a.bytes += length;
  const id = crypto.randomBytes(16).toString('base64url');
  const temp = `${filePath(id)}.part`;
  const out = fs.createWriteStream(temp);
  let size = 0;
  let failed = false;
  // The room it needs is held while it arrives, and given back however it ends (an upload cut
  // short, too: otherwise anyone could fill the store with uploads they never finish).
  let held = true;
  const release = () => { if (held) { held = false; fileBytes -= length; } };
  const fail = (status, error) => { failed = true; release(); out.destroy(); fs.rm(temp, { force: true }, () => {}); answer(status, { error }); };
  fileBytes += length;
  req.on('data', chunk => {
    size += chunk.length;
    if (size > length && !failed) { fail(413, 'too big'); req.destroy(); }
  });
  req.on('aborted', () => { if (!failed) fail(400, 'cut short'); });
  out.on('error', () => { if (!failed) fail(507, 'relay full'); });
  req.pipe(out);
  out.on('finish', () => {
    release();
    if (failed) return;
    if (size !== length) return fail(400, 'cut short');
    // Removed (or closed) while it arrived: not kept.
    if (!mailboxes.get(to)?.tokens?.has(tokenHash)) return fail(403, 'not allowed');
    try {
      fs.renameSync(temp, filePath(id));
      fs.writeFileSync(`${filePath(id)}.json`, JSON.stringify({ hash: fetchHash, at: Date.now(), to, from: tokenHash }));
    } catch { return fail(507, 'relay full'); }
    files.set(id, { hash: fetchHash, size, at: Date.now(), to, from: tokenHash });
    fileBytes += size;
    answer(200, { id });
  });
}

// ── Reports (2.0: Block and Report) ──────────────────────────────────────────────────────────────
//
// Someone who blocks a contact may send us the messages it chose (in the clear: only the
// reporter can read them, and only it decides to send them), with a note and the reported
// mailbox's ID, so the operator can stop that mailbox. Kept on disk for review; nothing else.
const REPORT_MAX = 64 * 1024;
// Kept 90 days for review, then deleted (the privacy policy says so).
const REPORT_TTL_MS = 90 * 86_400_000;
let reportsPurged = 0;
function purgeReports(now) {
  if (!DATA) return;
  fs.readdir(`${DATA}/reports`, (err, names) => {
    if (err) return;
    for (const name of names) {
      const at = Number(name.split('-')[0]);
      if (Number.isFinite(at) && at + REPORT_TTL_MS < now) fs.rm(`${DATA}/reports/${name}`, { force: true }, () => {});
    }
  });
}
const REPORTS_PER_HOUR = 10; // per address

function onReport(body, address) {
  if (!withinLimit(address, 'report', REPORTS_PER_HOUR, 3_600_000)) return [429, { error: 'slow down' }];
  const mailbox = String(body.mailbox || '');
  const note = String(body.note || '').slice(0, 2000);
  const messages = Array.isArray(body.messages)
    ? body.messages.slice(0, 50).map(m => ({ text: String(m?.text || '').slice(0, 4000), sentAt: Number(m?.sentAt) || 0, fromThem: m?.fromThem === true }))
    : [];
  if (!MAILBOX_ID.test(mailbox)) return [400, { error: 'bad report' }];
  if (!DATA) { log('report (not kept: no RELAY_DATA)', mailbox.slice(0, 8)); return [200, { ok: true }]; }
  const report = JSON.stringify({ at: new Date().toISOString(), mailbox, note, messages });
  if (report.length > REPORT_MAX) return [413, { error: 'too big' }];
  try {
    fs.mkdirSync(`${DATA}/reports`, { recursive: true });
    writeAtomic(`${DATA}/reports/${Date.now()}-${crypto.randomBytes(6).toString('hex')}.json`, report);
  } catch { return [507, { error: 'relay full' }]; }
  log('report', mailbox.slice(0, 8));
  return [200, { ok: true }];
}

function onFileGet(req, res, url) {
  const id = url.searchParams.get('id') || '';
  const file = FILE_ID.test(id) ? files.get(id) : null;
  const token = b64url(req.headers['x-fetch-token']);
  if (!DATA || !file || token.length !== 32 || sha256(token) !== file.hash) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': file.size });
  const stream = fs.createReadStream(filePath(id));
  stream.on('error', () => res.destroy());
  stream.pipe(res);
  // Fetched once: gone when all of it was sent.
  res.on('finish', () => dropFile(id));
}

// ── GIF search (GIPHY, through the relay) ──────────────────────────────────────────────────────
//
// As in Signal: agents search GIPHY through the relay, so GIPHY sees the relay, never an agent's
// phone or address. Only Dossier devices may search: the request is signed like a mailbox request
// ("gif|<ts>|<nonce>|<offset>|<query>") by a key with a mailbox here, or by a connected HQ.
// The reply's token lets that device fetch the GIFs it was shown (only from GIPHY's media hosts)
// for 30 minutes. The chosen GIF is then sent sealed end to end like any photo: the person who
// receives it never contacts GIPHY. Off unless GIPHY_API_KEY is set.
const GIPHY_KEY = String(process.env.GIPHY_API_KEY || '').trim();
const GIPHY_API = String(process.env.GIPHY_API_URL || 'https://api.giphy.com').replace(/\/$/, '');
const GIPHY_RATING = ['g', 'pg', 'pg-13', 'r'].includes(process.env.GIPHY_RATING) ? process.env.GIPHY_RATING : 'pg-13';
const GIF_PAGE = 24;
const GIF_SEARCHES_PER_MINUTE = 30;      // per key
const GIF_MEDIA_PER_MINUTE = 400;        // per address
const GIF_MEDIA_MAX = 8 * 1024 * 1024;
const GIF_TOKEN_MS = 30 * 60_000;
const GIF_MEDIA_HOST = /^(media\d*|i)\.giphy\.com$/;
const gifSecret = crypto.randomBytes(32);
const gifSearches = new Map(); // key -> { minute, count }

const gifToken = () => {
  const expiry = String(Date.now() + GIF_TOKEN_MS);
  return `${expiry}.${crypto.createHmac('sha256', gifSecret).update(expiry).digest('base64url')}`;
};
function gifTokenValid(token) {
  const [expiry, mac] = String(token || '').split('.');
  if (!expiry || !mac || !(Number(expiry) > Date.now())) return false;
  const want = crypto.createHmac('sha256', gifSecret).update(expiry).digest();
  const got = b64url(mac);
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

// A Dossier device: a mailbox's owner, or the HQ connected with this key.
function gifSigner(body) {
  const keyText = String(body.key || '');
  const offset = Number.isInteger(body.offset) && body.offset >= 0 && body.offset <= 4_999 ? body.offset : null;
  const query = typeof body.q === 'string' ? body.q.trim().slice(0, 50) : null;
  if (offset === null || query === null || !KEY_TEXT.test(keyText)) return null;
  const raw = b64url(keyText);
  const id = vaultIdFor(raw);
  const known = mailboxes.has(id) || hosts.get(id)?.key?.equals?.(raw);
  if (!known) return null;
  if (!signedBy(keyText, body, `gif|${body.ts}|${body.nonce}|${body.offset}|${body.q}`)) return null;
  return { keyText, offset, query };
}

const rendition = r => r && typeof r.url === 'string' ? { url: r.url.split('?')[0], width: Number(r.width) || 0, height: Number(r.height) || 0, size: Number(r.size) || 0 } : null;

async function onGifSearch(body, name) {
  if (!GIPHY_KEY) return [503, { error: 'gif search is off' }];
  body.relayName = name;
  const who = gifSigner(body);
  if (!who) return [403, { error: 'not allowed' }];
  let b = gifSearches.get(who.keyText);
  if (!b) { b = { minute: 0, count: 0 }; gifSearches.set(who.keyText, b); }
  if (!counted(b, GIF_SEARCHES_PER_MINUTE)) return [429, { error: 'slow down' }];
  const params = new URLSearchParams({ api_key: GIPHY_KEY, limit: String(GIF_PAGE), offset: String(who.offset), rating: GIPHY_RATING, bundle: 'messaging_non_clips' });
  if (who.query) params.set('q', who.query);
  let data;
  try {
    const r = await fetch(`${GIPHY_API}/v1/gifs/${who.query ? 'search' : 'trending'}?${params}`, { redirect: 'error', signal: AbortSignal.timeout(8_000) });
    if (!r.ok) return [502, { error: 'giphy unavailable' }];
    const text = await r.text();
    if (text.length > 2 * 1024 * 1024) return [502, { error: 'giphy unavailable' }];
    data = JSON.parse(text);
  } catch {
    return [502, { error: 'giphy unavailable' }];
  }
  const gifs = (Array.isArray(data?.data) ? data.data : []).map(g => {
    // The picker's previews: GIPHY's lighter version (fewer frames), much smaller.
    const preview = rendition(g.images?.fixed_width_downsampled) || rendition(g.images?.fixed_width) || rendition(g.images?.fixed_height);
    const full = rendition(g.images?.downsized) || rendition(g.images?.original);
    if (!preview || !full || full.size > GIF_MEDIA_MAX) return null;
    if (![preview.url, full.url].every(u => { try { const x = new URL(u); return x.protocol === 'https:' && GIF_MEDIA_HOST.test(x.hostname); } catch { return false; } })) return null;
    return { id: String(g.id || ''), title: String(g.title || '').slice(0, 120), preview, full };
  }).filter(Boolean);
  const total = Number(data?.pagination?.total_count) || 0;
  const next = who.offset + GIF_PAGE < Math.min(total, 5_000) ? who.offset + GIF_PAGE : null;
  return [200, { gifs, next, token: gifToken() }];
}

// GET /gif/media?t=<token>&u=<a GIPHY media URL>: the GIF itself, fetched by the relay.
async function onGifMedia(url, address, res) {
  const fail = status => { res.writeHead(status); res.end(); };
  if (!GIPHY_KEY) return fail(503);
  if (!withinLimit(address, 'gif-media', GIF_MEDIA_PER_MINUTE)) return fail(429);
  if (!gifTokenValid(url.searchParams.get('t'))) return fail(403);
  let target;
  try { target = new URL(url.searchParams.get('u') || ''); } catch { return fail(400); }
  if (target.protocol !== 'https:' || !GIF_MEDIA_HOST.test(target.hostname) || target.port || target.username) return fail(400);
  try {
    const r = await fetch(target.origin + target.pathname, { redirect: 'error', signal: AbortSignal.timeout(15_000) });
    const type = String(r.headers.get('content-type') || '').split(';')[0].trim();
    if (!r.ok || !['image/gif', 'image/webp'].includes(type) || Number(r.headers.get('content-length') || 0) > GIF_MEDIA_MAX) return fail(502);
    const chunks = [];
    let size = 0;
    for await (const chunk of r.body) {
      size += chunk.length;
      if (size > GIF_MEDIA_MAX) return fail(502);
      chunks.push(chunk);
    }
    res.writeHead(200, { 'content-type': type, 'content-length': size, 'cache-control': 'private, max-age=3600', 'x-content-type-options': 'nosniff' });
    res.end(Buffer.concat(chunks));
  } catch {
    if (!res.headersSent) fail(502);
  }
}

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
    return;
  }
  if ((req.method === 'GET' || req.method === 'HEAD') && ['/privacy', '/privacy/', '/privacy.html'].includes(req.url.split('?')[0])) {
    if (PRIVACY_REDIRECT) { res.writeHead(302, { location: PRIVACY_REDIRECT }); res.end(); return; }
    if (!PRIVACY_PAGE) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, PAGE_HEADERS);
    res.end(req.method === 'HEAD' ? undefined : PRIVACY_PAGE);
    return;
  }
  if (req.method === 'GET' && req.url.startsWith('/gif/media?')) {
    let url;
    try { url = new URL(req.url, 'http://relay'); } catch { url = null; }
    if (!url) { res.writeHead(400); res.end(); return; }
    onGifMedia(url, addressOf(req), res);
    return;
  }
  if (req.method === 'POST' && req.url.startsWith('/files/upload?')) {
    let url;
    try { url = new URL(req.url, 'http://relay'); } catch { url = null; }
    if (!url) { res.writeHead(400); res.end(); return; }
    onFileUpload(req, res, url, addressOf(req));
    return;
  }
  if (req.method === 'GET' && req.url.startsWith('/files/get?')) {
    let url;
    try { url = new URL(req.url, 'http://relay'); } catch { url = null; }
    if (!url) { res.writeHead(400); res.end(); return; }
    onFileGet(req, res, url);
    return;
  }
  if (req.method === 'POST' && (req.url.startsWith('/mailbox/') || req.url.startsWith('/invite/') || req.url === '/gif/search' || req.url === '/report')) {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > Math.max(MAILBOX_ITEM_MAX, INVITE_MESSAGE_MAX) + 4096) { res.writeHead(413); res.end(); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (res.writableEnded) return;
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString()); } catch { body = null; }
      const address = addressOf(req);
      const answer = !body || typeof body !== 'object' ? Promise.resolve([400, { error: 'bad json' }])
        : req.url === '/gif/search'
          ? (withinLimit(address, 'mailbox', MAILBOX_REQUESTS_PER_MINUTE) ? onGifSearch(body, relayNameFor(req)) : Promise.resolve([429, { error: 'slow down' }]))
          : req.url === '/report'
            ? Promise.resolve(onReport(body, address))
          : req.url.startsWith('/invite/')
            ? Promise.resolve(onInvite(req.url, body, address, relayNameFor(req)))
            : Promise.resolve(onMailbox(req.url, body, address, relayNameFor(req)));
      answer.then(([status, reply]) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(reply));
      });
    });
    return;
  }
  res.writeHead(404);
  res.end();
});

const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_MESSAGE });

server.on('upgrade', (req, socket, head) => {
  let url;
  try { url = new URL(req.url, 'http://relay'); } catch { url = null; }
  if (!url || !['/host', '/connect', '/accept'].includes(url.pathname) || !connectionAllowed(req)) {
    socket.destroy();
    return;
  }
  socket.on('close', () => connectionClosed(req.dossierAddress));
  wss.handleUpgrade(req, socket, head, ws => {
    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });
    ws.on('error', () => {});
    if (url.pathname === '/host') onHost(ws, url, relayNameFor(req));
    else if (url.pathname === '/connect') onConnect(ws, url);
    else onAccept(ws, url, relayNameFor(req));
  });
});

// A Mac registers. It must sign a fresh challenge with the key its vault ID is derived from.
function onHost(ws, url, name) {
  let rawKey;
  try { rawKey = Buffer.from(url.searchParams.get('key') || '', 'base64url'); } catch { rawKey = Buffer.alloc(0); }
  if (rawKey.length !== 32) return ws.close(4400, 'bad key');
  const vault = vaultIdFor(rawKey);
  const nonce = crypto.randomBytes(32).toString('base64url');
  let authed = false;

  ws.send(JSON.stringify({ type: 'challenge', nonce }));
  const authTimer = setTimeout(() => { if (!authed) ws.close(4401, 'auth timeout'); }, 10_000);

  ws.on('message', data => {
    let msg;
    try { msg = JSON.parse(data.toString()); } catch { return ws.close(4400, 'bad message'); }
    if (authed) {
      // After signing in, a host may only ask for pushes to its own agents.
      if (msg.type === 'push') onPush(ws, vault, msg).catch(() => {});
      return;
    }
    const text = signedText(msg.v, name, `host:${nonce}`);
    if (msg.type !== 'auth' || text === null || !verify(rawKey, text, Buffer.from(String(msg.sig || ''), 'base64url'))) {
      return ws.close(4401, 'auth failed');
    }
    authed = true;
    clearTimeout(authTimer);
    const previous = hosts.get(vault);
    if (previous && previous.socket !== ws) previous.socket.close(4409, 'replaced');
    hosts.set(vault, { socket: ws, key: rawKey });
    ws.send(JSON.stringify({ type: 'ready', vault }));
    log('host online', vault.slice(0, 8));
  });

  ws.on('close', code => {
    clearTimeout(authTimer);
    if (authed) log('host closed', vault.slice(0, 8), code);
    if (hosts.get(vault)?.socket === ws) {
      hosts.delete(vault);
      log('host offline', vault.slice(0, 8));
    }
  });
}

// A device wants its Mac. Hold its messages until the Mac accepts the session.
function onConnect(ws, url) {
  const vault = url.searchParams.get('vault') || '';
  const host = hosts.get(vault);
  if (!host) return ws.close(4404, 'HQ is offline');
  const waiting = waitingFor.get(vault) || 0;
  if (waiting >= MAX_PENDING_PER_VAULT || pending.size >= MAX_PENDING_TOTAL) return ws.close(4429, 'busy');
  waitingFor.set(vault, waiting + 1);
  let waitingCounted = true;
  const done = () => {
    if (!waitingCounted) return;
    waitingCounted = false;
    const left = (waitingFor.get(vault) || 1) - 1;
    if (left > 0) waitingFor.set(vault, left); else waitingFor.delete(vault);
  };

  const id = crypto.randomBytes(16).toString('base64url');
  const entry = { device: ws, vault, buffer: [], size: 0, peer: null, timer: null };
  entry.done = done;
  entry.timer = setTimeout(() => {
    if (!entry.peer) { pending.delete(id); done(); ws.close(4408, 'HQ did not answer'); }
  }, SESSION_TIMEOUT_MS);
  pending.set(id, entry);

  ws.on('message', data => {
    if (entry.peer) return forward(ws, entry.peer, data);
    entry.size += data.length;
    if (entry.size > MAX_BUFFERED_BEFORE_ACCEPT) return ws.close(4413, 'too much data before accept');
    entry.buffer.push(data);
  });
  ws.on('close', () => {
    clearTimeout(entry.timer);
    pending.delete(id);
    done();
    if (entry.peer) entry.peer.close();
  });

  host.socket.send(JSON.stringify({ type: 'session', id }));
}

// The Mac opens the other half of a session, signed so nobody else can take it.
function onAccept(ws, url, name) {
  const vault = url.searchParams.get('vault') || '';
  const id = url.searchParams.get('session') || '';
  const host = hosts.get(vault);
  const entry = pending.get(id);
  let sig;
  try { sig = Buffer.from(url.searchParams.get('sig') || '', 'base64url'); } catch { sig = Buffer.alloc(0); }
  const text = signedText(url.searchParams.get('v'), name, `accept:${id}`);
  if (!host || !entry || entry.vault !== vault || text === null || !verify(host.key, text, sig)) {
    return ws.close(4403, 'not allowed');
  }
  pending.delete(id);
  entry.done();
  clearTimeout(entry.timer);
  entry.peer = ws;
  for (const data of entry.buffer) ws.send(data, { binary: true });
  entry.buffer = [];

  ws.on('message', data => forward(ws, entry.device, data));
  ws.on('close', () => entry.device.close());
}

// Passes bytes on, unless the other side stopped reading: the relay never holds much for anyone.
const MAX_BUFFERED_PER_SOCKET = 8 * 1024 * 1024;
function forward(from, to, data) {
  if (to.bufferedAmount > MAX_BUFFERED_PER_SOCKET) {
    from.close(4413, 'peer not reading');
    to.close(4413, 'not reading');
    return;
  }
  to.send(data, { binary: true });
}

setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    ws.ping();
  }
}, PING_INTERVAL_MS);

// A bug must not take the relay (and every queued message) down: log it and carry on.
process.on('uncaughtException', error => log('unexpected error', error?.stack || String(error)));
process.on('unhandledRejection', error => log('unexpected rejection', error?.stack || String(error)));

// 2.0: what was kept on disk before a restart.
loadMailboxes();
loadFiles();
loadClosed();
// Idle connections stay a while, so a phone's next request reuses one instead of meeting one just
// closed (Node closes them after 5 seconds otherwise; the apps close theirs after 55).
server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;
server.listen(PORT, () => {
  log(`dossier relay listening on ${server.address().port}, push: apple ${apnsEnabled ? 'on' : 'off'}, android ${FCM ? 'on' : 'off'}`);
  log(`mailboxes and files: ${DATA ? `kept in ${DATA}` : 'in memory only (no file store): set RELAY_DATA to keep them'}`);
  log(`gif search: ${GIPHY_KEY ? `on (GIPHY, rating ${GIPHY_RATING})` : 'off (GIPHY_API_KEY isn\'t set)'}`);
  log(RELAY_NAME ? `signed requests bound to ${RELAY_NAME}${ALLOW_UNBOUND ? ' (older apps\' unbound requests still accepted)' : ''}`
                 : 'RELAY_NAME isn\'t set: requests are bound to the Host header, which doesn\'t stop replays from another relay');
});
