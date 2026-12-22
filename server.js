"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const express = require("express");
const AdmZip = require("adm-zip");
const nodemailer = require("nodemailer");

const ROOT = __dirname;
loadEnvFile(path.join(ROOT, ".env"));

const PORT = parseInt(process.env.PORT || "3005", 10);
const RAW_ADMIN_PATH = String(process.env.ADMIN_PATH || "/sv-control").trim();
const ADMIN_PATH = RAW_ADMIN_PATH.startsWith("/") ? RAW_ADMIN_PATH.replace(/\/+$/, "") : `/${RAW_ADMIN_PATH.replace(/\/+$/, "")}`;
const DEFAULT_PANEL_URL = String(process.env.PANEL_URL || "").trim().replace(/\/+$/, "");

const RECOVERY_EMAIL = String(process.env.ADMIN_RECOVERY_EMAIL || "hasansir37287272@gmail.com").trim().toLowerCase();
const SMTP_USER = String(process.env.SMTP_USER || "").trim();
const SMTP_PASS = String(process.env.SMTP_PASS || "").trim();

const GITHUB_TOKEN = String(process.env.GITHUB_TOKEN || "").trim();
const GITHUB_USERNAME = String(process.env.GITHUB_USERNAME || "").trim();
const GITHUB_REPO_PRIVATE = String(process.env.GITHUB_REPO_PRIVATE || "false").toLowerCase() === "true";

const DATA_DIR = path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");
const AUTH_FILE = path.join(DATA_DIR, "auth.json");
const TEMPLATE_DIR = path.join(ROOT, "templates", "client_stub");
const PUBLIC_DIR = path.join(ROOT, "public");

fs.mkdirSync(DATA_DIR, { recursive: true });

function loadEnvFile(envPath) {
  if (!fs.existsSync(envPath)) return;
  const raw = fs.readFileSync(envPath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
    if (!process.env[key]) process.env[key] = val;
  }
}

// ---------- Password Hashing (scrypt + random salt — NEVER plaintext) ----------
function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(plain), salt, 64).toString("hex");
  return { salt, hash };
}

function checkPasswordHash(plain, record) {
  if (!record || !record.salt || !record.hash) return false;
  const derived = crypto.scryptSync(String(plain), record.salt, 64);
  const stored = Buffer.from(record.hash, "hex");
  if (derived.length !== stored.length) return false;
  return crypto.timingSafeEqual(derived, stored);
}

function loadAuthRecord() {
  if (fs.existsSync(AUTH_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(AUTH_FILE, "utf8"));
      if (parsed && parsed.salt && parsed.hash) return parsed;
    } catch (_) {}
  }
  const seed = String(process.env.ADMIN_PASSWORD || "").trim();
  if (!seed) {
    console.error("ERROR: ADMIN_PASSWORD is not set in .env and data/auth.json does not exist.");
    process.exit(1);
  }
  const rec = { ...hashPassword(seed), updatedAt: new Date().toISOString() };
  fs.writeFileSync(AUTH_FILE, JSON.stringify(rec, null, 2), "utf8");
  return rec;
}

function saveAuthPassword(newPlain) {
  const rec = { ...hashPassword(newPlain), updatedAt: new Date().toISOString() };
  const tmp = AUTH_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(rec, null, 2), "utf8");
  fs.renameSync(tmp, AUTH_FILE);
  return rec;
}

let AUTH_RECORD = loadAuthRecord();

// In-memory OTP store for Forgot Password (expires in 10 minutes, max 5 tries)
let RESET_OTP = null; // { codeHash, expiresAt, tries }

// ---------- Database ----------
function loadDB() {
  const empty = { customers: [], downloads: [], events: [] };
  try {
    if (!fs.existsSync(DB_FILE)) return empty;
    const parsed = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    return {
      customers: Array.isArray(parsed.customers) ? parsed.customers : [],
      downloads: Array.isArray(parsed.downloads) ? parsed.downloads : [],
      events: Array.isArray(parsed.events) ? parsed.events : []
    };
  } catch (_) {
    return empty;
  }
}

function saveDB(db) {
  const tmp = DB_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), "utf8");
  fs.renameSync(tmp, DB_FILE);
}

function randomCode(bytes = 12) {
  return crypto.randomBytes(bytes).toString("hex");
}

function generateOneTimeKey() {
  const raw = crypto.randomBytes(6).toString("hex").toUpperCase();
  return `SV-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

function safeFileSlug(name) {
  return String(name || "siyam-client")
    .replace(/[^a-zA-Z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48) || "siyam-client";
}

function getClientIp(req) {
  const xf = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  return (xf || req.socket.remoteAddress || "unknown").replace(/^::ffff:/, "");
}

function getPanelUrl(req) {
  if (DEFAULT_PANEL_URL) return DEFAULT_PANEL_URL;
  const proto = String(req.headers["x-forwarded-proto"] || req.protocol || "http").split(",")[0].trim();
  return `${proto}://${req.get("host")}`;
}

function addEvent(db, type, message, customerId = "") {
  db.events.unshift({
    id: randomCode(6),
    type,
    customerId,
    message,
    ts: new Date().toISOString()
  });
  if (db.events.length > 300) db.events = db.events.slice(0, 300);
}

// ---------- Admin Sessions (HttpOnly Cookie) ----------
const SESSIONS = new Map();
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

function parseCookies(req) {
  const out = {};
  const raw = String(req.headers.cookie || "");
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function requireAdmin(req, res, next) {
  const sid = parseCookies(req).sv_admin || "";
  const exp = SESSIONS.get(sid);
  if (!sid || !exp || exp < Date.now()) {
    if (sid) SESSIONS.delete(sid);
    return res.status(401).json({ ok: false, error: "Unauthorized" });
  }
  SESSIONS.set(sid, Date.now() + SESSION_TTL_MS);
  next();
}

function sanitizeCustomer(c, panelUrl) {
  const now = Date.now();
  const lastSeenMs = c.lastSeen ? Date.parse(c.lastSeen) : 0;
  const online = Boolean(c.status === "active" && lastSeenMs && now - lastSeenMs < 90 * 1000);
  return {
    id: c.id,
    customerName: c.customerName,
    botName: c.botName,
    platform: c.platform || "telegram",
    prefix: c.prefix || (c.platform === "messenger" ? "!" : "/"),
    adminId: c.adminId || "",
    infoPicUrl: c.infoPicUrl || "",
    ownerFbUrl: c.ownerFbUrl || "",
    status: c.status,
    notes: c.notes || "",
    downloadToken: c.downloadToken,
    downloadUrl: `${panelUrl}/d/${c.downloadToken}`,
    githubRepoUrl: c.githubRepoUrl || "",
    githubForkUrl: c.githubForkUrl || "",
    downloadCount: c.downloadCount || 0,
    lastDownloadAt: c.lastDownloadAt || null,
    licenseKey: c.licenseKey,
    keyUsed: Boolean(c.keyUsed),
    keyUsedAt: c.keyUsedAt || null,
    activatedIp: c.activatedIp || "",
    online,
    lastSeen: c.lastSeen || null,
    uptimeSeconds: Math.floor(c.uptimeSeconds || 0),
    createdAt: c.createdAt
  };
}

function getClientFiles(customer, panelUrl) {
  const isMessenger = (customer.platform || "telegram") === "messenger";
  const prefix = customer.prefix || (isMessenger ? "!" : "/");
  const replacements = {
    "{{BOT_NAME}}": customer.botName,
    "{{OWNER_NAME}}": customer.customerName,
    "{{CUSTOMER_ID}}": customer.id,
    "{{PANEL_URL}}": panelUrl,
    "{{PLATFORM}}": customer.platform || "telegram",
    "{{PREFIX}}": prefix,
    "{{ADMIN_ID}}": customer.adminId || "",
    "{{INFO_PIC_URL}}": customer.infoPicUrl || "",
    "{{OWNER_FB_URL}}": customer.ownerFbUrl || "",
    "{{ENTRY_FILE}}": isMessenger ? "Goat.js" : "tg_index.js"
  };

  const files = [];
  function walk(dir, rel = "") {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const nextRel = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        walk(full, nextRel);
      } else {
        const ext = path.extname(entry.name).toLowerCase();
        const isText = [".js", ".json", ".md", ".txt", ".env", ""].includes(ext) || entry.name === "LICENSE";
        if (isText) {
          let content = fs.readFileSync(full, "utf8");
          for (const [token, value] of Object.entries(replacements)) {
            content = content.split(token).join(value);
          }
          files.push({ rel: nextRel, buf: Buffer.from(content, "utf8") });
        } else {
          files.push({ rel: nextRel, buf: fs.readFileSync(full) });
        }
      }
    }
  }
  walk(TEMPLATE_DIR);

  if (isMessenger) {
    files.push({
      rel: "config.json",
      buf: Buffer.from(
        JSON.stringify(
          {
            botName: customer.botName,
            ownerName: customer.customerName,
            prefix,
            adminBot: customer.adminId ? [customer.adminId] : [],
            infoPicUrl: customer.infoPicUrl || "",
            ownerFbUrl: customer.ownerFbUrl || "",
            panelUrl,
            customerId: customer.id
          },
          null,
          2
        ),
        "utf8"
      )
    });
  } else {
    files.push({
      rel: "config.tg.json",
      buf: Buffer.from(
        JSON.stringify(
          {
            BOT_TOKEN: "",
            ADMIN_IDS: customer.adminId ? [customer.adminId] : [],
            PREFIX: prefix,
            BOT_NAME: customer.botName,
            OWNER_NAME: customer.customerName,
            INFO_PIC_URL: customer.infoPicUrl || "",
            OWNER_FB_URL: customer.ownerFbUrl || "",
            TG_API_ID: "",
            TG_API_HASH: "",
            PANEL_URL: panelUrl,
            CUSTOMER_ID: customer.id
          },
          null,
          2
        ),
        "utf8"
      )
    });
  }

  return files;
}

function buildRebrandedZip(customer, panelUrl) {
  const zip = new AdmZip();
  const folder = safeFileSlug(customer.botName);
  for (const f of getClientFiles(customer, panelUrl)) {
    zip.addFile(`${folder}/${f.rel}`, f.buf);
  }
  return zip.toBuffer();
}

async function createGitHubForkRepo(customer, panelUrl) {
  if (!GITHUB_TOKEN) {
    return { ok: false, error: "GITHUB_TOKEN is not set in .env" };
  }
  const headers = {
    Authorization: `Bearer ${GITHUB_TOKEN}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "User-Agent": "siyam-virus-panel"
  };

  let owner = GITHUB_USERNAME;
  if (!owner) {
    const meRes = await fetch("https://api.github.com/user", { headers });
    if (!meRes.ok) return { ok: false, error: `GitHub auth failed (${meRes.status})` };
    const me = await meRes.json();
    owner = me.login;
  }

  const repoName = `${safeFileSlug(customer.botName)}-${customer.id.slice(-4)}`.toLowerCase();
  const createRes = await fetch("https://api.github.com/user/repos", {
    method: "POST",
    headers,
    body: JSON.stringify({
      name: repoName,
      description: `${customer.botName} (${customer.platform}) — Licensed by Siyam Virus for ${customer.customerName}`,
      private: GITHUB_REPO_PRIVATE,
      auto_init: false
    })
  });

  if (!createRes.ok) {
    const errText = await createRes.text().catch(() => "");
    return { ok: false, error: `GitHub repo create failed (${createRes.status}): ${errText.slice(0, 140)}` };
  }

  const repo = await createRes.json();
  for (const f of getClientFiles(customer, panelUrl)) {
    const putRes = await fetch(`https://api.github.com/repos/${owner}/${repo.name}/contents/${f.rel}`, {
      method: "PUT",
      headers,
      body: JSON.stringify({
        message: `Initialize ${f.rel} for ${customer.botName}`,
        content: f.buf.toString("base64")
      })
    });
    if (!putRes.ok) {
      const errText = await putRes.text().catch(() => "");
      return { ok: false, error: `Upload failed for ${f.rel} (${putRes.status}): ${errText.slice(0, 120)}` };
    }
  }

  return {
    ok: true,
    repoUrl: repo.html_url,
    forkUrl: `${repo.html_url}/fork`
  };
}

// ---------- Express App ----------
const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "5mb" }));

// Public assets & unified main site
app.use("/styles.css", express.static(path.join(PUBLIC_DIR, "styles.css")));
app.get("/", (_req, res) => res.sendFile(path.join(PUBLIC_DIR, "index.html")));
app.get(ADMIN_PATH, (_req, res) => res.sendFile(path.join(PUBLIC_DIR, "admin.html")));

// Public lightweight status endpoint (zero secrets exposed)
app.get("/api/public/info", (_req, res) => {
  const db = loadDB();
  res.json({
    ok: true,
    brand: "SIYAM VIRUS",
    activeClients: db.customers.filter((c) => c.status === "active").length,
    totalDownloads: db.downloads.length
  });
});

// Unified Admin Auth (works for BOTH Profile Admin & Bot Controller)
app.post("/api/admin/login", (req, res) => {
  const password = String(req.body?.password || "");
  if (!checkPasswordHash(password, AUTH_RECORD)) {
    return res.status(401).json({ ok: false, error: "ACCESS DENIED — Invalid Password" });
  }
  const sid = randomCode(24);
  SESSIONS.set(sid, Date.now() + SESSION_TTL_MS);
  res.setHeader("Set-Cookie", `sv_admin=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`);
  return res.json({ ok: true });
});

app.post("/api/admin/logout", (req, res) => {
  const sid = parseCookies(req).sv_admin || "";
  if (sid) SESSIONS.delete(sid);
  res.setHeader("Set-Cookie", "sv_admin=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
  return res.json({ ok: true });
});

app.get("/api/admin/me", requireAdmin, (_req, res) => {
  res.json({ ok: true, githubEnabled: Boolean(GITHUB_TOKEN), smtpEnabled: Boolean(SMTP_USER && SMTP_PASS) });
});

// Forgot Password — Step 1: Send 6-digit OTP ONLY to authorized recovery Gmail
app.post("/api/admin/forgot/send", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (email !== RECOVERY_EMAIL) {
    return res.status(403).json({ ok: false, error: "Unauthorized recovery email address." });
  }
  if (!SMTP_USER || !SMTP_PASS) {
    return res.status(503).json({
      ok: false,
      error: "Email OTP is not configured yet. Set SMTP_USER and SMTP_PASS (Gmail App Password) in .env on your VPS."
    });
  }

  const code = String(crypto.randomInt(100000, 999999));
  const codeHash = crypto.createHash("sha256").update(code).digest("hex");
  RESET_OTP = {
    codeHash,
    expiresAt: Date.now() + 10 * 60 * 1000,
    tries: 0
  };

  try {
    const transporter = nodemailer.createTransport({
      service: "gmail",
      auth: { user: SMTP_USER, pass: SMTP_PASS }
    });
    await transporter.sendMail({
      from: `"SIYAM VIRUS Security" <${SMTP_USER}>`,
      to: RECOVERY_EMAIL,
      subject: "SIYAM VIRUS Admin Password Reset Code",
      text: `Your 6-digit admin password reset code is: ${code}\n\nThis code expires in 10 minutes. If you did not request this, ignore this email.`
    });
    return res.json({ ok: true, message: "6-digit verification code sent to your authorized Gmail." });
  } catch (err) {
    RESET_OTP = null;
    return res.status(500).json({ ok: false, error: `Failed to send email: ${err.message}` });
  }
});

// Forgot Password — Step 2: Verify OTP & set new scrypt-hashed password
app.post("/api/admin/forgot/reset", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const code = String(req.body?.code || "").trim();
  const newPassword = String(req.body?.newPassword || "");

  if (email !== RECOVERY_EMAIL) {
    return res.status(403).json({ ok: false, error: "Unauthorized recovery email." });
  }
  if (!RESET_OTP || RESET_OTP.expiresAt < Date.now()) {
    RESET_OTP = null;
    return res.status(400).json({ ok: false, error: "OTP expired or not requested. Request a new code." });
  }
  if (RESET_OTP.tries >= 5) {
    RESET_OTP = null;
    return res.status(429).json({ ok: false, error: "Too many failed attempts. Request a new code." });
  }
  if (newPassword.length < 6) {
    return res.status(400).json({ ok: false, error: "New password must be at least 6 characters." });
  }

  const incomingHash = crypto.createHash("sha256").update(code).digest();
  const storedHash = Buffer.from(RESET_OTP.codeHash, "hex");
  if (!crypto.timingSafeEqual(incomingHash, storedHash)) {
    RESET_OTP.tries += 1;
    return res.status(403).json({ ok: false, error: "Invalid OTP code." });
  }

  AUTH_RECORD = saveAuthPassword(newPassword);
  RESET_OTP = null;
  SESSIONS.clear();
  const db = loadDB();
  addEvent(db, "security", "Admin password was reset via Gmail OTP.");
  saveDB(db);
  return res.json({ ok: true, message: "Password updated securely. Please sign in with your new password." });
});

// Admin Overview & Full State
app.get("/api/admin/overview", requireAdmin, (req, res) => {
  const db = loadDB();
  const panelUrl = getPanelUrl(req);
  const customers = db.customers.map((c) => sanitizeCustomer(c, panelUrl));
  const stats = {
    totalCustomers: customers.length,
    activeCustomers: customers.filter((c) => c.status === "active").length,
    stoppedCustomers: customers.filter((c) => c.status === "stopped").length,
    onlineNow: customers.filter((c) => c.online).length,
    totalDownloads: db.downloads.length,
    totalHours: Number((customers.reduce((acc, c) => acc + c.uptimeSeconds, 0) / 3600).toFixed(2))
  };
  res.json({
    ok: true,
    githubEnabled: Boolean(GITHUB_TOKEN),
    smtpEnabled: Boolean(SMTP_USER && SMTP_PASS),
    stats,
    customers,
    downloads: db.downloads.slice(0, 150),
    events: db.events.slice(0, 80)
  });
});

// Backup Export / Restore
app.get("/api/admin/backup", requireAdmin, (_req, res) => {
  const db = loadDB();
  const stamp = new Date().toISOString().slice(0, 10);
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Content-Disposition", `attachment; filename="siyam-panel-backup-${stamp}.json"`);
  res.send(JSON.stringify(db, null, 2));
});

app.post("/api/admin/restore", requireAdmin, (req, res) => {
  const incoming = req.body;
  if (!incoming || !Array.isArray(incoming.customers)) {
    return res.status(400).json({ ok: false, error: "Invalid backup JSON file." });
  }
  const restored = {
    customers: incoming.customers,
    downloads: Array.isArray(incoming.downloads) ? incoming.downloads : [],
    events: Array.isArray(incoming.events) ? incoming.events : []
  };
  addEvent(restored, "restore", `Restored backup with ${restored.customers.length} customers.`);
  saveDB(restored);
  res.json({ ok: true, count: restored.customers.length });
});

// Create Customer + Rebranded ZIP + One-Time Key (+ optional GitHub Fork Repo)
app.post("/api/admin/customers", requireAdmin, async (req, res) => {
  const customerName = String(req.body?.customerName || "").trim().slice(0, 80);
  const botName = String(req.body?.botName || "").trim().slice(0, 80);
  const platform = ["telegram", "messenger"].includes(String(req.body?.platform || "").toLowerCase())
    ? String(req.body.platform).toLowerCase()
    : "telegram";
  const prefix = String(req.body?.prefix || (platform === "messenger" ? "!" : "/")).trim().slice(0, 5);
  const adminId = String(req.body?.adminId || "").trim().slice(0, 40);
  const infoPicUrl = String(req.body?.infoPicUrl || "").trim().slice(0, 400);
  const ownerFbUrl = String(req.body?.ownerFbUrl || "").trim().slice(0, 240);
  const notes = String(req.body?.notes || "").trim().slice(0, 240);
  const makeGithub = Boolean(req.body?.createGithubRepo);

  if (!customerName || !botName) {
    return res.status(400).json({ ok: false, error: "Customer name and Bot name are required." });
  }

  const panelUrl = getPanelUrl(req);
  const customer = {
    id: `cust_${randomCode(6)}`,
    customerName,
    botName,
    platform,
    prefix,
    adminId,
    infoPicUrl,
    ownerFbUrl,
    notes,
    status: "active",
    downloadToken: randomCode(14),
    githubRepoUrl: "",
    githubForkUrl: "",
    downloadCount: 0,
    lastDownloadAt: null,
    licenseKey: generateOneTimeKey(),
    keyUsed: false,
    keyUsedAt: null,
    sessionToken: null,
    activatedIp: "",
    lastSeen: null,
    lastHeartbeatMs: 0,
    uptimeSeconds: 0,
    createdAt: new Date().toISOString()
  };

  let githubNote = "";
  if (makeGithub && GITHUB_TOKEN) {
    const gh = await createGitHubForkRepo(customer, panelUrl);
    if (gh.ok) {
      customer.githubRepoUrl = gh.repoUrl;
      customer.githubForkUrl = gh.forkUrl;
    } else {
      githubNote = gh.error;
    }
  }

  const db = loadDB();
  db.customers.unshift(customer);
  addEvent(db, "create", `Created ${botName} for ${customerName} (${platform})${customer.githubRepoUrl ? " + GitHub Repo" : ""}`, customer.id);
  saveDB(db);

  res.status(201).json({
    ok: true,
    customer: sanitizeCustomer(customer, panelUrl),
    githubError: githubNote || null
  });
});

app.post("/api/admin/customers/:id/github-repo", requireAdmin, async (req, res) => {
  const db = loadDB();
  const customer = db.customers.find((c) => c.id === req.params.id);
  if (!customer) return res.status(404).json({ ok: false, error: "Customer not found." });
  const panelUrl = getPanelUrl(req);
  const gh = await createGitHubForkRepo(customer, panelUrl);
  if (!gh.ok) return res.status(400).json({ ok: false, error: gh.error });
  customer.githubRepoUrl = gh.repoUrl;
  customer.githubForkUrl = gh.forkUrl;
  addEvent(db, "github", `Created GitHub Fork Repo for ${customer.botName}: ${gh.repoUrl}`, customer.id);
  saveDB(db);
  res.json({ ok: true, customer: sanitizeCustomer(customer, panelUrl) });
});

app.post("/api/admin/customers/:id/status", requireAdmin, (req, res) => {
  const status = String(req.body?.status || "").toLowerCase();
  if (!["active", "stopped"].includes(status)) {
    return res.status(400).json({ ok: false, error: "Status must be 'active' or 'stopped'." });
  }
  const db = loadDB();
  const customer = db.customers.find((c) => c.id === req.params.id);
  if (!customer) return res.status(404).json({ ok: false, error: "Customer not found." });

  customer.status = status;
  if (status === "stopped") customer.lastHeartbeatMs = 0;
  addEvent(db, status === "stopped" ? "stop" : "allow", `${status === "stopped" ? "Stopped" : "Allowed"} ${customer.botName} (${customer.customerName})`, customer.id);
  saveDB(db);
  res.json({ ok: true, customer: sanitizeCustomer(customer, getPanelUrl(req)) });
});

app.post("/api/admin/customers/:id/regenerate-key", requireAdmin, (req, res) => {
  const db = loadDB();
  const customer = db.customers.find((c) => c.id === req.params.id);
  if (!customer) return res.status(404).json({ ok: false, error: "Customer not found." });

  customer.licenseKey = generateOneTimeKey();
  customer.keyUsed = false;
  customer.keyUsedAt = null;
  customer.sessionToken = null;
  customer.lastHeartbeatMs = 0;
  addEvent(db, "key", `Regenerated One-Time Key for ${customer.botName}`, customer.id);
  saveDB(db);
  res.json({ ok: true, customer: sanitizeCustomer(customer, getPanelUrl(req)) });
});

app.delete("/api/admin/customers/:id", requireAdmin, (req, res) => {
  const db = loadDB();
  const idx = db.customers.findIndex((c) => c.id === req.params.id);
  if (idx === -1) return res.status(404).json({ ok: false, error: "Customer not found." });
  const [removed] = db.customers.splice(idx, 1);
  addEvent(db, "delete", `Deleted ${removed.botName} (${removed.customerName})`, removed.id);
  saveDB(db);
  res.json({ ok: true });
});

// Tracked Rebranded ZIP Download Endpoint
app.get("/d/:token", (req, res) => {
  const db = loadDB();
  const customer = db.customers.find((c) => c.downloadToken === req.params.token);
  if (!customer) return res.status(404).send("Download link not found.");
  if (customer.status !== "active") {
    return res.status(403).send("This package has been suspended by the owner (Siyam Virus).");
  }

  const nowIso = new Date().toISOString();
  const ip = getClientIp(req);
  const ua = String(req.headers["user-agent"] || "").slice(0, 140);
  customer.downloadCount = (customer.downloadCount || 0) + 1;
  customer.lastDownloadAt = nowIso;

  db.downloads.unshift({
    id: randomCode(6),
    customerId: customer.id,
    customerName: customer.customerName,
    botName: customer.botName,
    ip,
    userAgent: ua,
    countAfter: customer.downloadCount,
    ts: nowIso
  });
  if (db.downloads.length > 500) db.downloads = db.downloads.slice(0, 500);
  addEvent(db, "download", `${customer.customerName} downloaded ${customer.botName}.zip (#${customer.downloadCount})`, customer.id);
  saveDB(db);

  const buf = buildRebrandedZip(customer, getPanelUrl(req));
  const filename = `${safeFileSlug(customer.botName)}.zip`;
  res.setHeader("Content-Type", "application/zip");
  res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
  res.setHeader("Cache-Control", "no-store");
  res.send(buf);
});

// Client One-Time Key Activation
app.post("/api/client/activate", (req, res) => {
  const key = String(req.body?.key || "").trim().toUpperCase();
  const customerId = String(req.body?.customerId || "").trim();
  if (!key) return res.status(400).json({ ok: false, error: "License key is required." });

  const db = loadDB();
  const customer = db.customers.find((c) => c.licenseKey === key && (!customerId || c.id === customerId));
  if (!customer) return res.status(403).json({ ok: false, error: "Invalid license key. Contact Siyam Virus." });
  if (customer.status !== "active") return res.status(403).json({ ok: false, error: "This license is stopped by the owner (Siyam Virus)." });
  if (customer.keyUsed) return res.status(403).json({ ok: false, error: "This one-time key has already been used and expired." });

  const now = Date.now();
  const ip = getClientIp(req);
  customer.keyUsed = true;
  customer.keyUsedAt = new Date(now).toISOString();
  customer.sessionToken = `svs_${randomCode(24)}`;
  customer.activatedIp = ip;
  customer.lastSeen = new Date(now).toISOString();
  customer.lastHeartbeatMs = now;

  addEvent(db, "activate", `${customer.botName} activated (one-time key expired) from ${ip}`, customer.id);
  saveDB(db);

  res.json({
    ok: true,
    sessionToken: customer.sessionToken,
    botName: customer.botName,
    ownerName: customer.customerName,
    prefix: customer.prefix || "/",
    infoPicUrl: customer.infoPicUrl || "",
    ownerFbUrl: customer.ownerFbUrl || "",
    message: `Activated ${customer.botName}. One-time key is now expired.`
  });
});

// Client Live Heartbeat
app.post("/api/client/heartbeat", (req, res) => {
  const token = String(req.body?.sessionToken || "").trim();
  if (!token) return res.status(401).json({ ok: false, allowed: false, error: "Missing session token." });

  const db = loadDB();
  const customer = db.customers.find((c) => c.sessionToken === token);
  if (!customer) return res.status(401).json({ ok: false, allowed: false, error: "Session revoked or invalid." });
  if (customer.status !== "active") return res.status(403).json({ ok: false, allowed: false, error: "Stopped by owner (Siyam Virus)." });

  const now = Date.now();
  if (customer.lastHeartbeatMs && now > customer.lastHeartbeatMs) {
    const delta = Math.min(90, Math.round((now - customer.lastHeartbeatMs) / 1000));
    customer.uptimeSeconds = (customer.uptimeSeconds || 0) + delta;
  }
  customer.lastHeartbeatMs = now;
  customer.lastSeen = new Date(now).toISOString();
  customer.activatedIp = getClientIp(req);
  saveDB(db);

  res.json({
    ok: true,
    allowed: true,
    botName: customer.botName,
    ownerName: customer.customerName,
    prefix: customer.prefix || "/",
    infoPicUrl: customer.infoPicUrl || "",
    ownerFbUrl: customer.ownerFbUrl || "",
    uptimeSeconds: customer.uptimeSeconds
  });
});

// Protected Core Command Endpoint
app.post("/api/client/command", (req, res) => {
  const token = String(req.body?.sessionToken || "").trim();
  const cmd = String(req.body?.command || "").trim().toLowerCase();
  const db = loadDB();
  const customer = db.customers.find((c) => c.sessionToken === token);
  if (!customer || customer.status !== "active") {
    return res.status(403).json({ ok: false, allowed: false, error: "Access denied. Contact Siyam Virus." });
  }
  if (cmd === "ping") {
    return res.json({ ok: true, reply: `${customer.botName} (${customer.platform}) is online — managed by ${customer.customerName}.` });
  }
  if (cmd === "info") {
    return res.json({
      ok: true,
      reply: `Bot: ${customer.botName}\nOwner: ${customer.customerName}\nPrefix: ${customer.prefix || "/"}\nInfo Pic: ${customer.infoPicUrl || "not set"}\nFacebook: ${customer.ownerFbUrl || "not set"}`
    });
  }
  return res.json({ ok: true, reply: `${customer.botName} processed "${cmd}" via Siyam Virus core server.` });
});

app.listen(PORT, () => {
  console.log(`SIYAM VIRUS Unified Site running on http://0.0.0.0:${PORT}`);
  console.log(`Main Site / Profile : http://localhost:${PORT}/`);
  console.log(`Admin / Controller  : http://localhost:${PORT}${ADMIN_PATH}`);
  console.log(`GitHub Auto-Fork    : ${GITHUB_TOKEN ? "ENABLED" : "DISABLED"}`);
  console.log(`Email OTP Recovery  : ${SMTP_USER && SMTP_PASS ? "ENABLED" : "DISABLED (set SMTP_USER/SMTP_PASS)"}`);
});
