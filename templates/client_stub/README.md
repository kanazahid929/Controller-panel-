# {{BOT_NAME}}

Authorized **{{PLATFORM}}** client repository configured for **{{OWNER_NAME}}** (Prefix: `{{PREFIX}}`).  
Protected by the **Siyam Virus** private license server. No standalone bot engine is included in this repository.

## Quick Start (After Forking & Cloning)

```bash
ls
npm start
```

1. On first launch, enter your **One-Time Activation Key** (`SV-XXXX-XXXX-XXXX`) provided by **Siyam Virus**.
2. Once activated, the key expires immediately on the server and a local `session.json` is saved.
3. Put your own bot credentials inside `config.tg.json` (Telegram) or `config.json` / `account.txt` (Messenger) — never share them publicly.
4. For 24/7 uptime: `pm2 start bot_client.js --name "{{BOT_NAME}}" && pm2 save`

> For license renewal, ownership verification, or a new activation key, contact **Siyam Virus**.
