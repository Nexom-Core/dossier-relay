// GIF search through the relay: only Dossier devices, only GIPHY's media hosts. `npm test`.
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
const RELAY = new URL('..', import.meta.url).pathname.replace(/\/$/, '');
let failures = 0;
const check = (ok, what) => { console.log(ok ? 'ok  ' : 'FAIL', what); if (!ok) failures += 1; };

// A stand-in for GIPHY's API.
let asked = null;
const giphy = http.createServer((req, res) => {
  asked = new URL(req.url, 'http://x');
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({
    data: [
      { id: 'abc', title: 'Cat', images: { fixed_width: { url: 'https://media2.giphy.com/media/abc/200w.gif?cid=1', width: '200', height: '150', size: '9000' }, downsized: { url: 'https://media2.giphy.com/media/abc/giphy-downsized.gif', width: '400', height: '300', size: '90000' } } },
      { id: 'bad', title: 'Elsewhere', images: { fixed_width: { url: 'https://evil.example/a.gif' }, downsized: { url: 'https://evil.example/b.gif' } } },
    ],
    pagination: { total_count: 100, count: 2, offset: 0 },
  }));
});
await new Promise(r => giphy.listen(0, '127.0.0.1', r));

const port = 20000 + Math.floor(Math.random() * 1000);
const relay = spawn('node', [RELAY + '/server.js'], {
  env: { ...process.env, PORT: String(port), APNS_KEY: '', FCM_SERVICE_ACCOUNT: '', RELAY_NAME: 'relay.test', GIPHY_API_KEY: 'k', GIPHY_API_URL: `http://127.0.0.1:${giphy.address().port}` },
  stdio: ['ignore', 'pipe', 'inherit'],
});
await new Promise(r => relay.stdout.on('data', d => { if (String(d).includes('listening')) r(); }));
const base = `http://127.0.0.1:${port}`;

const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const key = publicKey.export({ format: 'jwk' }).x;
const fresh = () => [Math.floor(Date.now() / 1000), crypto.randomBytes(16).toString('base64url')];
const signed = (text, ts, nonce) => crypto.sign(null, Buffer.from(`dossier relay v2|relay.test|${text}`), privateKey).toString('base64url');
const post = async (path, body) => fetch(`${base}${path}`, { method: 'POST', body: JSON.stringify(body) });
const search = async (q, offset = 0) => {
  const [ts, nonce] = fresh();
  return post('/gif/search', { key, ts, nonce, v: 2, q, offset, sig: signed(`gif|${ts}|${nonce}|${offset}|${q}`) });
};

check((await search('cat')).status === 403, 'a key without a mailbox here can\'t search');
{ const [ts, nonce] = fresh(); await post('/mailbox/collect', { key, ts, nonce, v: 2, sig: signed(`collect|${ts}|${nonce}|-|-`) }); }
const r = await search('cat');
check(r.status === 200, 'a device with a mailbox can search');
const page = await r.json();
check(asked?.pathname === '/v1/gifs/search' && asked.searchParams.get('q') === 'cat' && asked.searchParams.get('rating') === 'pg-13', 'the relay asks GIPHY, with a rating');
check(page.gifs.length === 1 && page.gifs[0].preview.url === 'https://media2.giphy.com/media/abc/200w.gif', 'only GIFs on GIPHY\'s media hosts come back, without tracking parameters');
check(page.next === 24 && typeof page.token === 'string', 'the next page and a media token');
await search('');
check(asked?.pathname === '/v1/gifs/trending', 'an empty search shows trending GIFs');
{
  const [ts, nonce] = fresh();
  const body = { key, ts, nonce, v: 2, q: 'dog', offset: 0, sig: signed(`gif|${ts}|${nonce}|0|cat`) };
  check((await post('/gif/search', body)).status === 403, 'a search with another query than the one signed is refused');
}
const media = u => fetch(`${base}/gif/media?t=${encodeURIComponent(page.token)}&u=${encodeURIComponent(u)}`);
check((await fetch(`${base}/gif/media?t=nope&u=${encodeURIComponent('https://media2.giphy.com/a.gif')}`)).status === 403, 'media needs a token from a search');
check((await media('https://evil.example/a.gif')).status === 400, 'media only from GIPHY\'s hosts');
check((await media('http://media2.giphy.com/a.gif')).status === 400, '… over https only');
check((await media('https://media2.giphy.com:8443/a.gif')).status === 400, '… on the normal port');
check((await media('https://media.giphy.com.evil.example/a.gif')).status === 400, '… not a look-alike host');

relay.kill(); giphy.close();
if (failures) { console.error(`${failures} failed`); process.exit(1); }
