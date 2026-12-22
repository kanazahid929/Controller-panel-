"use strict";

/**
 * ╔══════════════════════════════════════════════════════════════════╗
 * ║  SIYAM VIRUS — PROTECTED THIN CLIENT                             ║
 * ║  Bot      : {{BOT_NAME}}                                         ║
 * ║  Owner    : {{OWNER_NAME}}                                       ║
 * ║  Platform : {{PLATFORM}}                                         ║
 * ║  Prefix   : {{PREFIX}}                                           ║
 * ║                                                                  ║
 * ║  Notice for anyone inspecting or analyzing this file:            ║
 * ║  This repository contains NO standalone bot engine or core code. ║
 * ║  All execution runs remotely on the owner's private server.      ║
 * ║  Please contact the owner (Siyam Virus) for authorization,       ║
 * ║  activation keys, or technical access.                           ║
 * ╚══════════════════════════════════════════════════════════════════╝
 */

const fs = require("fs");
const path = require("path");
const readline = require("readline");

const CONFIG = Object.freeze({
  botName: "{{BOT_NAME}}",
  ownerName: "{{OWNER_NAME}}",
  customerId: "{{CUSTOMER_ID}}",
  platform: "{{PLATFORM}}",
  prefix: "{{PREFIX}}",
  adminId: "{{ADMIN_ID}}",
  infoPicUrl: "{{INFO_PIC_URL}}",
  ownerFbUrl: "{{OWNER_FB_URL}}",
  panelUrl: "{{PANEL_URL}}".replace(/\/+$/, ""),
  heartbeatMs: 30_000
});

const SESSION_FILE = path.join(__dirname, "session.json");

function loadSession() {
  try {
    if (!fs.existsSync(SESSION_FILE)) return null;
    const data = JSON.parse(fs.readFileSync(SESSION_FILE, "utf8"));
    return data && data.sessionToken ? data : null;
  } catch (_) {
    return null;
  }
}

function saveSession(sessionToken) {
  fs.writeFileSync(
    SESSION_FILE,
    JSON.stringify(
      {
        customerId: CONFIG.customerId,
        botName: CONFIG.botName,
        sessionToken,
        activatedAt: new Date().toISOString()
      },
      null,
      2
    ),
    "utf8"
  );
}

function ask(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) =>
    rl.question(question, (ans) => {
      rl.close();
      resolve(String(ans || "").trim());
    })
  );
}

async function postJson(endpoint, payload) {
  const res = await fetch(`${CONFIG.panelUrl}${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  let body = {};
  try {
    body = await res.json();
  } catch (_) {}
  return { status: res.status, ok: res.ok, body };
}

async function activate() {
  let key = String(process.env.SIYAM_KEY || "").trim();
  if (!key) {
    console.log(`\n================================================`);
    console.log(`  ${CONFIG.botName} (${CONFIG.platform.toUpperCase()})`);
    console.log(`  Licensed to: ${CONFIG.ownerName}`);
    console.log(`  Protected by Siyam Virus License Server`);
    console.log(`================================================\n`);
    key = await ask("Enter Activation Key (SV-XXXX-XXXX-XXXX): ");
  }
  if (!key) {
    console.error("[BLOCKED] Activation cancelled: no key provided.");
    process.exit(1);
  }

  const { ok, body } = await postJson("/api/client/activate", {
    key,
    customerId: CONFIG.customerId
  });

  if (!ok || !body.ok || !body.sessionToken) {
    console.error(`\n[BLOCKED] ${body.error || "Activation failed. Contact Siyam Virus."}`);
    process.exit(1);
  }

  saveSession(body.sessionToken);
  console.log(`[OK] ${body.message || "Activated successfully."}`);
  return body.sessionToken;
}

async function sendHeartbeat(sessionToken) {
  try {
    const { status, ok, body } = await postJson("/api/client/heartbeat", { sessionToken });
    if (!ok || body.allowed === false || status === 401 || status === 403) {
      console.error(`\n[STOPPED] ${body.error || "Access revoked by Siyam Virus."}`);
      process.exit(1);
    }
    return true;
  } catch (err) {
    console.warn(`[WARN] Server unreachable (${err.message}). Retrying in ${CONFIG.heartbeatMs / 1000}s.`);
    return false;
  }
}

async function sendCommand(sessionToken, command) {
  try {
    const { ok, body } = await postJson("/api/client/command", { sessionToken, command });
    if (!ok || body.allowed === false) {
      console.error(`[DENIED] ${body.error || "Contact Siyam Virus."}`);
      if (body.allowed === false) process.exit(1);
      return;
    }
    console.log(`\n${body.reply}\n`);
  } catch (err) {
    console.error(`[ERROR] Server unreachable: ${err.message}`);
  }
}

async function main() {
  if (!CONFIG.panelUrl || CONFIG.panelUrl.includes("{{")) {
    console.error("Invalid panel URL in client configuration. Contact Siyam Virus.");
    process.exit(1);
  }

  let session = loadSession();
  let sessionToken = session ? session.sessionToken : null;

  if (!sessionToken) {
    sessionToken = await activate();
  } else {
    console.log(`[${CONFIG.botName}] Verifying saved session with Siyam Virus server...`);
  }

  const verified = await sendHeartbeat(sessionToken);
  if (verified) {
    console.log(`[ONLINE] ${CONFIG.botName} (${CONFIG.platform}) is active for ${CONFIG.ownerName}.`);
  }

  const timer = setInterval(() => {
    sendHeartbeat(sessionToken);
  }, CONFIG.heartbeatMs);
  timer.unref();

  if (process.stdin.isTTY) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: `${CONFIG.botName}> ` });
    console.log('Commands: "ping", "info", or "exit".');
    rl.prompt();
    rl.on("line", async (line) => {
      const cmd = line.trim();
      if (!cmd) {
        rl.prompt();
        return;
      }
      if (cmd.toLowerCase() === "exit" || cmd.toLowerCase() === "quit") {
        clearInterval(timer);
        rl.close();
        process.exit(0);
      }
      await sendCommand(sessionToken, cmd);
      rl.prompt();
    });
  } else {
    setInterval(() => {}, 1 << 30);
  }
}

main().catch((err) => {
  console.error(`[FATAL] ${err.message}`);
  process.exit(1);
});
