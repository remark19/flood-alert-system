# HydroGuard — flood alert & evacuation system

Express + SQLite dashboard for DRRMO staff and resident pre-registration. Sensor readings come from an Arduino on the local PC via `COM10`; emergency alerts are sent by SMS through **Textbee** and by email through **Brevo**.

## Quick start (local)

```powershell
npm install
npm start
```

Open `http://localhost:3000`. For the Arduino reader, run `npm run bridge` in a second terminal (or `npm run bridge -- 115200` for ESP32 boards).

Staff accounts: `admin` (superadmin), `op1` (operator), `view1` (viewer). Passwords are intentionally not documented here — rotate the demo accounts before exposing the site publicly.

---

## SMS setup (Textbee)

SMS is sent through [Textbee](https://textbee.dev), a free gateway that uses an Android phone as the sender. Brevo is used for **email only** — the two paths are independent.

1. Create a free account at <https://app.textbee.dev/register> (no credit card).
2. Install the Textbee Android app on a phone with an active **Philippine SIM** (Globe, Smart, DITO, or TNT) and keep it online, charging, and connected to Wi-Fi or mobile data. Use the PH SIM as Android's default SMS SIM.
3. Register that phone as a device in the Textbee dashboard.
4. Create an API key and add it to `.env`:

   ```env
   TEXTBEE_API_KEY=your-textbee-api-key
   # Optional: choose a specific device; blank uses the default phone
   TEXTBEE_DEVICE_ID=
   ```

5. Restart the server. The free plan allows **300 SMS/month and 50/day**, which is per recipient — a broadcast to 60 residents will stop at the daily cap.

Test with a single controlled number before broadcasting to residents. The adapter (`sms.js`) normalizes Philippine numbers automatically: `09xxxxxxxxx`, `639xxxxxxxxx`, and `+639xxxxxxxxx` all become `+639xxxxxxxxx`.

> The gateway phone must stay reachable. If it is offline, Textbee queues messages until it reconnects. A `200` from Textbee means the message was queued, not delivered.
>
> Use a **PH SIM for PH recipients**. A foreign SIM (for example a US Verizon line) can report `sent` while the carrier silently drops the international message. The SIM also needs load or an unli-text promo: Textbee's free 300/month covers API use, not the carrier's per-SMS charge.
>
> The sensor auto-alert re-sends every 5 minutes while the level stays `WARNING`/`DANGER`/`CRITICAL` (see `AUTO_ALERT_COOLDOWN_MS` in `server.js`). With Textbee's 50/day cap, a long event can exhaust SMS quickly; email fallback continues for subscribers who have an address.

---

## Deploy through Cloudflare (free plan)

Cloudflare Containers requires a paid Workers plan, so this project uses **Cloudflare Tunnel** instead. The app keeps running on this Windows PC (where the Arduino is plugged in) and Cloudflare securely publishes it — **no port forwarding, no static IP, no domain required** for a quick tunnel.

### 1. Install cloudflared

Already installed on this PC (`C:\Program Files (x86)\cloudflared\cloudflared.exe`). The start scripts find it automatically, even before your terminal PATH refreshes. To install elsewhere:

```powershell
winget install --id Cloudflare.cloudflared --accept-package-agreements --accept-source-agreements
cloudflared --version
```

### 2. Confirm `.env`

`.env` is git-ignored and must stay that way. Required values:

- `SESSION_SECRET` — at least 32 random characters (yours is already set)
- `DEVICE_API_KEY` — used by the Arduino bridge
- `BREVO_API_KEY`, `BREVO_SMTP_USER`, `BREVO_SMTP_PASS` — for email alerts
- `TEXTBEE_API_KEY` — for SMS alerts (see [SMS setup](#sms-setup-textbee) below)
- `ADMIN_PASSWORD` — only used when the users table is empty; the existing admin keeps its current password

`COOKIE_SECURE=false` in `.env` is fine for local HTTP. The production start script overrides it to `true` for the HTTPS tunnel.

### 3. Start everything

```powershell
.\deploy\start-all.ps1
```

That opens two windows:

1. **HydroGuard server** — `NODE_ENV=production`, secure cookies, port 3000 on all interfaces
2. **Cloudflare quick tunnel** — prints a URL like `https://random-words.trycloudflare.com`

Keep both windows open. Copy the `https://…trycloudflare.com` URL and share it. The URL changes whenever the tunnel restarts.

Verified on this machine: the public URL served `/health` and the dashboard with HTTP 200. If provisioning ever returns `429`, retry once — it is a transient rate limit on account-less tunnels.

If you prefer separate control:

```powershell
.\deploy\start-production.ps1   # terminal 1
.\deploy\start-tunnel.ps1       # terminal 2
npm run bridge                  # terminal 3, only if the Arduino is connected
```

### 4. Verify the public site

- `https://<your-url>/health` → `{"success":true,"status":"ok",...}`
- Home page loads with the registration counter
- Staff login works (`op1` is a safe test account)
- Database tab shows residents when signed in as operator/superadmin
- Sensor ingest works (run `npm run bridge`; the bridge posts to `http://localhost:3000/api/water-level` with the device key)

Do **not** test Broadcast with real recipients — it sends actual SMS/email.

> Production mode uses `Secure` cookies, so staff sign-in only persists over the **HTTPS tunnel URL**. `http://localhost:3000` still loads the public pages, but use the tunnel URL for logging in.

### 5. Make it permanent (optional, requires a domain in Cloudflare)

Quick tunnels do not appear in the Cloudflare dashboard and have no uptime guarantee. Once you add a domain to your Cloudflare account:

```powershell
cloudflared tunnel login
cloudflared tunnel create hydroguard
cloudflared tunnel route dns hydroguard flood.yourdomain.com
```

Copy `deploy/cloudflared/config.example.yml` to `deploy/cloudflared/config.yml`, replace the tunnel UUID and hostname, then:

```powershell
.\deploy\start-tunnel.ps1 -Named -TunnelName hydroguard
```

The named tunnel appears in the Cloudflare dashboard under **Zero Trust → Networks → Tunnels**, and the hostname stays the same across restarts.

### 6. Keep it running after reboot (optional)

Use **Task Scheduler** with two tasks (trigger: *At startup*):

| Task | Action |
|---|---|
| HydroGuard server | `powershell.exe -ExecutionPolicy Bypass -File "C:\Users\Mark\Documents\flood-alert-system\flood-alert-system\flood-alert-system\deploy\start-production.ps1"` |
| Cloudflare tunnel | `powershell.exe -ExecutionPolicy Bypass -File "…\deploy\start-tunnel.ps1"` (or with `-Named` once configured) |

Start the server task first; add a 30-second delay to the tunnel task.

---

## Security notes

- Production refuses to start without a 32+ character `SESSION_SECRET` and `COOKIE_SECURE=true`.
- Express trusts one proxy hop, so rate limiting sees the real visitor IP from Cloudflare.
- Login is rate-limited. Anonymous registration is capped at **30/hour per IP**; signed-in staff are exempt so they can pre-register residents in bulk. Cross-origin state-changing requests are rejected.
- Security headers are set on every response.
- `.env`, `*.sqlite`, logs, and tunnel credentials are ignored by git — never commit them.
- `npm audit --omit=dev` reports **0 vulnerabilities**.

## Structure

| File | Purpose |
|---|---|
| `server.js` | Express app, routes, session and security middleware |
| `auth.js` | Login, roles, user management, audit log |
| `db.js` | SQLite schema and migrations (`DATA_DIR` override supported) |
| `sms.js` | Textbee SMS adapter (isolated from Brevo email) |
| `arduino-bridge.js` | Reads `COM10` and posts readings to `/api/water-level` |
| `public/index.html` | Dashboard UI |
| `deploy/` | Cloudflare Tunnel start scripts and config template |
