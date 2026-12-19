# Dossier relay

The relay [Dossier](https://nexomcore.com/dossier) uses to connect phones with HQ Server away from home, and to hold contacts' sealed messages and files until they're collected. It's a single Node.js file, and everything that passes through it is end-to-end encrypted: it can't read any of it. NexomCore runs one that every copy of Dossier uses; this is its code, so you can check what it does, or run your own.

- **Licence:** [GNU AGPL v3](LICENSE). If you run a changed version for others, you publish your changes.
- **Security:** see Dossier's [security documents](https://github.com/Nexom-Core/dossier-hq/tree/main/security) (what the relay sees, the protocol, test vectors) and [SECURITY.md](SECURITY.md) to report a problem.
- **Tests:** `npm ci && npm test` (Node.js 20 or later).
- **Contributing:** bug reports are welcome; code changes aren't accepted for now. See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Names:** "Dossier" and "NexomCore" are NexomCore's names. The licence lets you run and change this code, not use those names or logos for your own service: call a relay you run something of your own, and don't suggest it's run or endorsed by NexomCore.

## Run your own

This part is for a person or an organisation that wants their Dossier devices to use a relay they run themselves, instead of relying only on the built-in one.

## What a relay is, and whether you need one

At home, iPhones reach the Mac (HQ) directly over the local network. Away from home they need a meeting point on the internet. That's the relay: a small Node.js server that both sides connect out to.

- **It can't read anything.** Every session is end-to-end encrypted between the iPhone and HQ. The relay pipes sealed bytes from one socket to the other.
- **It holds very little.** It has no database. It keeps which HQs are online and the sessions being set up in memory, and sealed messages and files waiting in mailboxes (deleted once collected, messages after 30 days at most) in memory or, with `RELAY_DATA` set, in a folder that survives restarts.
- **A mailbox can be closed by its owner** (from December 2026). When Dossier is erased on a phone, the phone closes its mailbox with a request signed by the mailbox's own key: waiting messages and files are deleted, and only the mailbox ID, the close time and the token hashes of the contacts allowed at that moment are kept for a year, so those contacts are told the mailbox was closed instead of their messages waiting forever. Anyone else gets the same answer as for a mailbox that doesn't exist. Collecting with the same key again (a restore) reopens it.
- **It sees network details.** IP addresses, times and data sizes, like any internet server.

**You don't need your own relay.** Every copy of Dossier already uses the built-in relay. Running your own is useful if you want:

- your traffic to go through infrastructure you control, for example for an organisation's policy;
- a relay close to you, for speed;
- a second relay, so devices keep working if the built-in one is down.

### How your relay and the built-in one work together

| | Built-in relay | Your relay |
| --- | --- | --- |
| Used for connections | As a backup | First choice |
| Used for offline mailboxes | Yes | Yes (devices try your relay first) |
| Sends push notifications | Yes | No: see [Push notifications](#push-notifications) |
| Can be turned off in the app | No | Yes, remove it in Devices |

Devices learn about your relay automatically from HQ the next time they sync. Nothing needs changing on the phones.

**Contacts (Dossier 2.0 and later)** — people you add by QR code or invite — always use the built-in relay for now: the apps don't yet let you choose another for them. Your own relay is for your HQ Server and its devices.

## Requirements

- **Node.js 20 or later** (24 LTS recommended). The only dependency is `ws`.
- **HTTPS with a valid certificate.** Devices connect with `wss://`. A self-signed certificate won't work.
- **WebSockets** allowed through every proxy and load balancer in front of it.
- **Always on.** Connections are long-lived. Don't use a host that sleeps when idle, and don't use serverless functions.
- **One copy only.** The relay keeps its state in memory, so an HQ and its iPhones must reach the same process. Don't scale out to several instances or put it behind a round-robin load balancer. One small server is plenty.
- **Idle timeouts of at least 60 seconds** on any proxy. The relay pings every 25 seconds to keep connections open.

**Sizing.** It's light. 1 vCPU and 512 MB of memory serve many HQs. Mailboxes are capped at 64 MB in total in memory, or 4 GB with `RELAY_DATA` (both can be changed), and each frame at 5 MB. Most of the cost is outbound data, roughly the size of the files and messages your devices exchange while away from home.

## Choose a way to host it

| Option | Best for | Effort |
| --- | --- | --- |
| [A. Azure App Service](#option-a-azure-app-service) | The quickest route; the script does everything | Low |
| [B. Docker on any server](#option-b-docker-on-any-server) | A VPS or a server you already run | Medium |
| [C. Node with systemd](#option-c-node-with-systemd-and-nginx) | A Linux server without Docker | Medium |

All files referred to are in this repository.

### Option A: Azure App Service

You need an Azure subscription and the Azure CLI (`az`).

1. Sign in: `az login`
2. Pick a name. It becomes `https://<name>.azurewebsites.net` and must be unique across Azure.
3. Run the script. The region and resource group are optional (defaults are `australiaeast` and `dossier-rg`):

   ```sh
   cd Relay
   POLICY_OPERATOR="Example Ltd" POLICY_CONTACT="privacy@example.com" \
     ./deploy-azure.sh <name> westeurope my-dossier-rg
   ```

   It creates a Linux B1 plan (always on, WebSockets on, HTTPS only, TLS 1.2+), uploads the relay, and checks it's healthy.
4. Note the address it prints: `wss://<name>.azurewebsites.net`

**Cost.** About US$13 a month for B1, plus outbound data (about US$0.09 per GB after the first 100 GB a month). Prices vary by region.

**Update later:** run the same command again. It reuses what already exists.

### Option B: Docker on any server

1. Build the image on the server:

   ```sh
   cd Relay
   docker build -t dossier-relay .
   ```

2. Run it, listening only on the server itself (HTTPS goes in front, in the next step):

   ```sh
   docker run -d --name dossier-relay --restart unless-stopped \
     -p 127.0.0.1:8080:8080 \
     -e POLICY_OPERATOR="Example Ltd" -e POLICY_CONTACT="privacy@example.com" \
     dossier-relay
   ```

3. Put HTTPS in front. With [Caddy](https://caddyserver.com), which gets a certificate automatically, this is the whole `Caddyfile`:

   ```
   relay.example.com {
       reverse_proxy 127.0.0.1:8080
   }
   ```

   Point a DNS record for `relay.example.com` at the server, and open ports 80 and 443.
4. Your address is `wss://relay.example.com`

**Update later:** `docker build` again, then `docker rm -f dossier-relay` and the same `docker run`.

### Option C: Node with systemd and nginx

1. Copy `package.json`, `package-lock.json`, `server.js` and `privacy.html` to `/opt/dossier-relay`, then install:

   ```sh
   cd /opt/dossier-relay && npm ci --omit=dev
   ```

2. Create `/etc/systemd/system/dossier-relay.service`:

   ```ini
   [Unit]
   Description=Dossier relay
   After=network-online.target

   [Service]
   WorkingDirectory=/opt/dossier-relay
   ExecStart=/usr/bin/node server.js
   Environment=PORT=8080 NODE_ENV=production
   Environment="POLICY_OPERATOR=Example Ltd" POLICY_CONTACT=privacy@example.com
   Restart=always
   DynamicUser=yes
   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes

   [Install]
   WantedBy=multi-user.target
   ```

   Then: `sudo systemctl enable --now dossier-relay`
3. Put nginx in front, with a certificate (for example from Let's Encrypt with `certbot --nginx`). The `Upgrade` headers and long timeouts are what make WebSockets work:

   ```nginx
   server {
       listen 443 ssl http2;
       server_name relay.example.com;
       # ssl_certificate and ssl_certificate_key: added by certbot

       client_max_body_size 1m;
       access_log off;   # the relay doesn't need IP logs; keep them off

       location / {
           proxy_pass http://127.0.0.1:8080;
           proxy_http_version 1.1;
           proxy_set_header Upgrade $http_upgrade;
           proxy_set_header Connection "upgrade";
           proxy_set_header Host $host;
           proxy_read_timeout 3600s;
           proxy_send_timeout 3600s;
       }
   }
   ```

4. Your address is `wss://relay.example.com`

## Check it's working

```sh
curl https://relay.example.com/health
```

You should see something like `ok hosts=0 pending=0 push=off apple=off android=off mailboxes=0`. It shows counts only, nothing about who is connected.

Your relay's privacy page is at `https://relay.example.com/privacy`.

## Connect HQ to it

1. On the Mac, open Dossier › **Devices** › **Away from home (relays)**.
2. Under **Your own relay**, enter your address (`wss://…`) and click **Save**.
3. The status should change to online within a few seconds. `hosts=` on the health page goes up by one.

Paired iPhones pick up the new relay the next time they sync with HQ. To check, turn off Wi-Fi on an iPhone and open Dossier: it should still reach HQ.

**To stop using it,** click **Remove** next to the address. Devices go back to the built-in relay only.

## Push notifications

Your relay runs with push notifications off (`push=off`), and that's expected. Notifications still work, because HQ always sends them through the built-in relay.

Why: Apple only delivers notifications for the Dossier app when they're signed with the app publisher's private push key. That key never leaves the built-in relay, and shouldn't be shared with anyone.

**For a relay serving its own build of the apps** (under its own bundle ID and Apple developer team), it can send that app's notifications:

1. In your Apple developer account, create an APNs key (Certificates, Identifiers & Profiles › Keys). Download the `.p8` file. Keep it private.
2. On Azure, run `./setup-push.sh <app-name> <key-vault-name> <key-id> <team-id> <bundle-id> [resource-group]`. Then upload the `.p8` yourself, as the script explains, so the key goes only into your Key Vault.
3. Elsewhere, set these environment variables for the relay: `APNS_KEY` (the `.p8` contents), `APNS_KEY_ID`, `APNS_TEAM_ID` and `APNS_TOPIC` (your bundle ID). Keep them in your platform's secret store, not in a file next to the code.

**Android** notifications go through Firebase Cloud Messaging, under the Firebase project named in the app's `google-services.json`. Only that project's service account can send them, so the same applies: they work through the built-in relay, or your own relay if you build the Android app with your own Firebase project.

1. In the Firebase console (your project › Project settings › Service accounts), click **Generate new private key**. It downloads a `.json` file. Keep it private.
2. On Azure, run `./setup-fcm.sh <app-name> <key-vault-name> [resource-group]`. Then upload the `.json` yourself, as the script explains, restart the relay and delete the downloaded file.
3. Elsewhere, set `FCM_SERVICE_ACCOUNT` to the file's contents, in your platform's secret store.
4. The health page shows `android=on`. On the Android phone, Settings › Notifications › Send a test notification checks it end to end.

## Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | Port the relay listens on |
| `RELAY_DATA` | Not set (in memory only) | A folder where mailboxes and the file store are kept, so they survive restarts (the Dockerfile uses `/data`) |
| `RELAY_MAILBOX_BYTES` | 64 MB, or 4 GB with `RELAY_DATA` | All mailboxes together |
| `RELAY_FILE_BYTES` | 4 GB | The file store (contacts' photos and files) |
| `RELAY_URGENT_PER_CONTACT` | `3` | Urgent (SOS) wakes per contact an hour, so muting can't be got round |
| `RELAY_NAME` | The request's Host header | The relay's public host name as apps use it (`relay.example.net`). Signed requests are bound to it, so they can't be replayed from another relay: set it |
| `RELAY_REQUIRE_BOUND` | Not set | `1` refuses requests from apps older than 27 Nov 2026, which don't bind them to the relay |
| `GIPHY_API_KEY` | Not set (GIF search off) | A GIPHY API key (free from developers.giphy.com). Agents and HQ then search GIFs through the relay, so GIPHY never sees their devices |
| `GIPHY_RATING` | `pg-13` | The most GIPHY's results may be rated: `g`, `pg`, `pg-13` or `r` |
| `POLICY_OPERATOR` | Not set: `/privacy` goes to NexomCore's policy on nexomcore.com | Your name or organisation, shown on `/privacy` (setting this or `POLICY_CONTACT` makes the relay serve its own `privacy.html`) |
| `POLICY_CONTACT` | Not set: as above | An email address or `https://` link for privacy questions, shown on `/privacy` |
| `APNS_KEY`, `APNS_KEY_ID`, `APNS_TEAM_ID`, `APNS_TOPIC` | Not set (push off) | Only for your own build of the app; see above |
| `FCM_SERVICE_ACCOUNT` | Not set (Android push off) | The Firebase service account `.json`, for Android notifications; see above |

The limits (frame size, mailbox size and quotas, rate limits) are constants at the top of `server.js`. The defaults suit almost everyone.

## Security checklist

- [ ] HTTPS only, TLS 1.2 or later, with a valid certificate.
- [ ] The Node port (8080) isn't reachable from the internet. Only the HTTPS proxy is.
- [ ] Request logging is off, or kept short. The relay itself logs only events, never IP addresses or contents.
- [ ] The relay runs as an unprivileged user (the Dockerfile and the systemd unit above already do).
- [ ] Operating system and Node.js updates are applied regularly.
- [ ] If you run your own build with push, the `.p8` key is in a secret store and nowhere else.
- [ ] `/privacy` shows your name and a working contact, if other people use your relay.

You don't need to back anything up. The relay has no data worth keeping, and devices reconnect by themselves after a restart. Messages waiting in mailboxes during a restart are lost from the relay, but the senders hand HQ a copy once it's back.

## Troubleshooting

| What you see | Likely cause |
| --- | --- |
| HQ shows the relay as offline | The address is wrong, it doesn't start with `wss://`, or the certificate isn't valid. Open `https://<address>/health` in a browser on the Mac. |
| Health works, but HQ never comes online | WebSockets are blocked by a proxy. Check the `Upgrade` and `Connection` headers (nginx) or that WebSockets are on (Azure). |
| Connections drop every minute or so | A proxy's idle timeout is shorter than 60 seconds. Raise it. |
| iPhones away from home show "HQ is offline" | HQ is asleep or off, or isn't connected to the relay. Check `hosts=` on the health page. |
| Works sometimes, fails other times | More than one copy of the relay is running behind a load balancer. Run one. |
| `push=off` on the health page | Expected for your own relay. Notifications go through the built-in relay. |

Logs: `docker logs -f dossier-relay`, `journalctl -u dossier-relay -f`, or on Azure `az webapp log tail -g <resource-group> -n <name>`.
