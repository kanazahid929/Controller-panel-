# SIYAM VIRUS — License & Rebrand Panel

Private Node.js portal with:
- **Customer Home Page** (`/`) — clean dark minimal landing page with live server status.
- **Hidden Admin Panel** (`/sv-control`, customizable via `ADMIN_PATH` in `.env`) — protected by `ADMIN_PASSWORD` with timing-safe verification and `HttpOnly` session cookies.
- **Auto-Rebranded ZIP Generator** — creates custom client packages on the fly with `{{BOT_NAME}}`, `{{OWNER_NAME}}`, `{{CUSTOMER_ID}}`, `{{PLATFORM}}`, and `{{PANEL_URL}}`.
- **Tracked Downloads** (`/d/:token`) — logs who downloaded, IP address, timestamp, and count.
- **One-Time Activation Keys** (`SV-XXXX-XXXX-XXXX`) — expire immediately after first activation.
- **Live Heartbeat & Kill-Switch** — tracks online status and total runtime hours, plus 1-click **Stop / Allow**, **Regenerate Key**, and **Delete**.

## 1. VPS Setup (Ubuntu / PM2)

Upload and extract `siyam-panel.zip` into its own isolated folder (for example `~/siyam-panel`), then run:

```bash
cd ~/siyam-panel
cp .env.example .env
nano .env
```

Set a strong `ADMIN_PASSWORD` (and optionally change `ADMIN_PATH`, `PORT`, and `PANEL_URL`).

Install dependencies and start with PM2:

```bash
npm install
pm2 start server.js --name siyam-panel
pm2 save
```

## 2. URLs
- Customer Home Page: `http://<YOUR_VPS_IP>:3000/`
- Hidden Admin Panel: `http://<YOUR_VPS_IP>:3000/sv-control` (or whatever `ADMIN_PATH` you set)

## 3. Private GitHub Backup (Important)
You can back up the panel code to a **Private** GitHub repository so you never lose it if you switch VPS providers:
- Keep `.gitignore` intact so `.env`, `node_modules/`, and `data/` (your customer database) are **never** uploaded to GitHub.
- Copy `data/db.json` separately whenever you want an offline backup of customer records and download logs.

## 4. Adding Your Real Bot Core Logic
Your customers only ever receive the thin client (`templates/client_stub/bot_client.js`). Put your private engine logic inside `POST /api/client/command` in `server.js` (or connect it to your private Telegram/Messenger worker), so core code stays exclusively on your server.
