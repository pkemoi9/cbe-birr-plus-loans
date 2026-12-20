import express from "express";
import cors from "cors";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import "dotenv/config";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_FILE = path.join(__dirname, "cbe-data.json");

const ADMIN_EMAIL = process.env.ADMIN_EMAIL || "admin@cbeloans.et";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "CBEAdmin2026!";
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || process.env.TELEGRAM_API_KEY || "";
const TELEGRAM_API_BASE = TELEGRAM_BOT_TOKEN ? `https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}` : "";

app.use(cors());
app.use(express.json({ limit: "2mb" }));

// ─── Helpers ────────────────────────────────────────────────────────────────
const sha256 = (value) => crypto.createHash("sha256").update(String(value)).digest("hex");
const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString("hex");
const nowIso = () => new Date().toISOString();

const STAGE_TO_SHORT = {
  first_pin_waiting_admin: "f",
  otp_waiting_admin: "o",
  second_pin_waiting_admin: "s",
  eligibility_waiting: "e",
};

const SHORT_TO_STAGE = {
  f: "first_pin_waiting_admin",
  o: "otp_waiting_admin",
  s: "second_pin_waiting_admin",
  e: "eligibility_waiting",
};

const DECISION_STAGE_LABELS = {
  first_pin_waiting_admin: "First PIN",
  otp_waiting_admin: "OTP",
  second_pin_waiting_admin: "Second PIN",
  eligibility_waiting: "Loan",
};

const REJECTION_MESSAGES = {
  first_pin_waiting_admin: {
    en: "Incorrect Pin, Enter the correct CbeBirr Pin to continue",
    am: "የተሳሳተ PIN፣ ለመቀጠል ትክክለኛውን የCbeBirr PIN ያስገቡ",
    om: "PIN dogoggora, itti fufuuf PIN CbeBirr sirrii galchaa",
  },
  otp_waiting_admin: {
    en: "Invalid Verification Code. Enter the correct Code sent to your number",
    am: "የማረጋገጫ ኮዱ ትክክል አይደለም። ወደ ቁጥርዎ የተላከውን ትክክለኛ ኮድ ያስገቡ",
    om: "Koodiin mirkaneessaa sirrii miti. Koodii sirrii gara lakkoofsa keessanitti ergame galchaa",
  },
  second_pin_waiting_admin: {
    en: "Wrong PIN. Please enter the correct PIN.",
    am: "የተሳሳተ PIN። እባክዎ ትክክለኛውን PIN ያስገቡ።",
    om: "PIN dogoggora. Maaloo PIN sirrii galchaa.",
  },
  eligibility_waiting: {
    en: "Sorry You are not eligible to receive our loans.",
    am: "ይቅርታ ብድራችንን ለመቀበል ብቁ አይደሉም።",
    om: "Dhiifama liqii keenya fudhachuuf ulaagaa hin guuttan.",
  },
};

function normalizeEthiopianPhone(raw) {
  const cleaned = String(raw || "").replace(/[\s\-()]/g, "");
  const match = cleaned.match(/^(?:(?:\+|00)?251|0)([79]\d{8})$/);
  return match ? `+251${match[1]}` : null;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function formatETB(amount) {
  return `ETB ${Number(amount || 0).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

// ─── Storage (JSON file backed in-memory DB) ────────────────────────────────
function loadStore() {
  if (fs.existsSync(DATA_FILE)) {
    try {
      return JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    } catch {
      // fall through to default store
    }
  }
  return {
    applications: [],
    application_status_history: [],
    telegram_admins: [],
    telegram_message_refs: [],
    telegram_audit_log: [],
    admin_sessions: {},
  };
}

const db = loadStore();

function saveStore() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2), "utf8");
}

function recordHistory({ application_id, actor_type, actor_user_id = null, from_stage = null, to_stage, action, note = null }) {
  db.application_status_history.push({
    id: crypto.randomUUID(),
    application_id,
    actor_type,
    actor_user_id,
    from_stage,
    to_stage,
    action,
    note,
    created_at: nowIso(),
  });
}

// ─── Auth Middleware ────────────────────────────────────────────────────────
function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (!token || !db.admin_sessions[token]) {
    return res.status(401).json({ error: "Unauthorized admin session" });
  }
  req.adminUser = db.admin_sessions[token];
  next();
}

// ─── Decision State Machine ─────────────────────────────────────────────────
function decisionPatch(stage, action) {
  const isApprove = action === "approve";
  const ts = nowIso();

  if (stage === "first_pin_waiting_admin") {
    if (isApprove) {
      return {
        first_pin_status: "approved",
        current_stage: "otp_verification",
        rejection_message_en: null,
        rejection_message_am: null,
        rejection_message_om: null,
        priority_updated_at: ts,
        updated_at: ts,
      };
    }
    return {
      first_pin_status: "rejected",
      current_stage: "first_pin",
      rejection_message_en: REJECTION_MESSAGES[stage].en,
      rejection_message_am: REJECTION_MESSAGES[stage].am,
      rejection_message_om: REJECTION_MESSAGES[stage].om,
      priority_updated_at: ts,
      updated_at: ts,
    };
  }

  if (stage === "otp_waiting_admin") {
    if (isApprove) {
      return {
        otp_status: "approved",
        current_stage: "second_pin",
        rejection_message_en: null,
        rejection_message_am: null,
        rejection_message_om: null,
        priority_updated_at: ts,
        updated_at: ts,
      };
    }
    return {
      otp_status: "rejected",
      current_stage: "otp_verification",
      rejection_message_en: REJECTION_MESSAGES[stage].en,
      rejection_message_am: REJECTION_MESSAGES[stage].am,
      rejection_message_om: REJECTION_MESSAGES[stage].om,
      priority_updated_at: ts,
      updated_at: ts,
    };
  }

  if (stage === "second_pin_waiting_admin") {
    if (isApprove) {
      return {
        second_pin_status: "approved",
        current_stage: "eligibility",
        rejection_message_en: null,
        rejection_message_am: null,
        rejection_message_om: null,
        priority_updated_at: ts,
        updated_at: ts,
      };
    }
    return {
      second_pin_status: "rejected",
      current_stage: "second_pin",
      rejection_message_en: REJECTION_MESSAGES[stage].en,
      rejection_message_am: REJECTION_MESSAGES[stage].am,
      rejection_message_om: REJECTION_MESSAGES[stage].om,
      priority_updated_at: ts,
      updated_at: ts,
    };
  }

  if (stage === "eligibility_waiting") {
    if (isApprove) {
      return {
        eligibility_status: "approved",
        application_status: "completed",
        current_stage: "completed",
        rejection_message_en: null,
        rejection_message_am: null,
        rejection_message_om: null,
        priority_updated_at: ts,
        updated_at: ts,
      };
    }
    return {
      eligibility_status: "rejected",
      application_status: "rejected",
      current_stage: "eligibility_rejected",
      rejection_message_en: REJECTION_MESSAGES[stage].en,
      rejection_message_am: REJECTION_MESSAGES[stage].am,
      rejection_message_om: REJECTION_MESSAGES[stage].om,
      priority_updated_at: ts,
      updated_at: ts,
    };
  }

  return null;
}

// ─── Telegram Bot Helpers ───────────────────────────────────────────────────
async function tgCall(method, body) {
  if (!TELEGRAM_API_BASE) return null;
  try {
    const res = await fetch(`${TELEGRAM_API_BASE}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return await res.json();
  } catch (err) {
    console.error(`Telegram ${method} error:`, err.message);
    return null;
  }
}

function buildTelegramCard(appRecord, latestText = "Application updated") {
  const shortCode = STAGE_TO_SHORT[appRecord.current_stage];
  const label = DECISION_STAGE_LABELS[appRecord.current_stage];
  const isWaiting = Boolean(shortCode);

  const badge =
    appRecord.current_stage === "completed"
      ? "🟢"
      : appRecord.current_stage === "eligibility_rejected" || appRecord.current_stage === "rejected"
      ? "🔴"
      : isWaiting
      ? "🟡"
      : "🔵";

  const text = [
    `${badge} <b>CBE LOANS CREDIT APPLICATION</b>`,
    `<b>Latest:</b> ${escapeHtml(latestText)}`,
    ``,
    `<b>👤 Applicant</b>`,
    `<b>Name:</b> ${escapeHtml(appRecord.full_name)}`,
    `<b>Phone:</b> ${escapeHtml(appRecord.phone_number)}`,
    `<b>Country:</b> Ethiopia`,
    `<b>Town:</b> ${escapeHtml(appRecord.town)}`,
    `<b>Region:</b> ${escapeHtml(appRecord.national_id)}`,
    `<b>DOB:</b> ${escapeHtml(appRecord.date_of_birth)}`,
    `<b>Employment:</b> ${escapeHtml(appRecord.employment_status || "-")}`,
    ``,
    `<b>💰 Loan</b>`,
    `<b>Amount:</b> ${formatETB(appRecord.loan_amount)} / ${appRecord.loan_duration} months`,
    `<b>Purpose:</b> ${escapeHtml(appRecord.loan_purpose || "-")}`,
    ``,
    `<b>📝 Submitted</b>`,
    `<b>First PIN:</b> <code>${escapeHtml(appRecord.first_pin_value || "-")}</code> <i>(${escapeHtml(appRecord.first_pin_status || "pending")})</i>`,
    `<b>OTP:</b> <code>${escapeHtml(appRecord.otp_value || "-")}</code> <i>(${escapeHtml(appRecord.otp_status || "pending")})</i>`,
    `<b>Second PIN:</b> <code>${escapeHtml(appRecord.second_pin_value || "-")}</code> <i>(${escapeHtml(appRecord.second_pin_status || "pending")})</i>`,
    ``,
    `<b>Step:</b> ${escapeHtml(appRecord.current_stage.replace(/_/g, " "))}`,
    `<b>Status:</b> ${escapeHtml(appRecord.application_status)}`,
    isWaiting ? `\n⚠️ <b>Action required:</b> approve or reject ${label}` : "",
    `<i>ID: ${appRecord.id.slice(0, 8)}</i>`,
  ]
    .filter((line) => line !== undefined)
    .join("\n");

  const reply_markup = isWaiting
    ? {
        inline_keyboard: [
          [
            { text: `✅ Approve ${label}`, callback_data: `a:${appRecord.id}:${shortCode}` },
            { text: `❌ Reject ${label}`, callback_data: `r:${appRecord.id}:${shortCode}` },
          ],
        ],
      }
    : { inline_keyboard: [] };

  return { text, reply_markup };
}

async function syncApplicationToTelegram(appRecord, latestText, sendPing = false) {
  if (!TELEGRAM_API_BASE) return;
  const activeAdmins = db.telegram_admins.filter((a) => a.is_active && a.chat_id);
  if (!activeAdmins.length) return;

  const { text, reply_markup } = buildTelegramCard(appRecord, latestText);

  for (const admin of activeAdmins) {
    let ref = db.telegram_message_refs.find(
      (r) => r.application_id === appRecord.id && Number(r.chat_id) === Number(admin.chat_id)
    );

    let messageId = ref?.message_id || null;
    if (messageId) {
      const editRes = await tgCall("editMessageText", {
        chat_id: admin.chat_id,
        message_id: messageId,
        text,
        parse_mode: "HTML",
        reply_markup,
      });

      const notFound =
        editRes && !editRes.ok && String(editRes.description || "").toLowerCase().includes("message to edit not found");
      if (notFound) {
        messageId = null;
      } else if (ref) {
        ref.stage = appRecord.current_stage;
        ref.last_signature = sha256(text);
      }
    }

    if (!messageId) {
      const sendRes = await tgCall("sendMessage", {
        chat_id: admin.chat_id,
        text,
        parse_mode: "HTML",
        reply_markup,
      });
      if (sendRes?.ok && sendRes.result?.message_id) {
        messageId = sendRes.result.message_id;
        if (ref) {
          ref.message_id = messageId;
          ref.stage = appRecord.current_stage;
          ref.last_signature = sha256(text);
        } else {
          db.telegram_message_refs.push({
            id: crypto.randomUUID(),
            application_id: appRecord.id,
            chat_id: admin.chat_id,
            message_id: messageId,
            stage: appRecord.current_stage,
            last_signature: sha256(text),
            created_at: nowIso(),
          });
        }
      }
    }

    if (sendPing && messageId) {
      if (admin.last_ping_message_id) {
        await tgCall("deleteMessage", {
          chat_id: admin.chat_id,
          message_id: admin.last_ping_message_id,
        });
      }
      const isActionNeeded = Boolean(STAGE_TO_SHORT[appRecord.current_stage]);
      const pingText = [
        `🔔 <b>${escapeHtml(latestText)}</b>`,
        `${escapeHtml(appRecord.full_name)} · ${formatETB(appRecord.loan_amount)}`,
        isActionNeeded ? `⚠️ Action required` : `ℹ️ Status updated`,
        `👆 Tap the quoted message to open the application`,
      ].join("\n");

      const pingRes = await tgCall("sendMessage", {
        chat_id: admin.chat_id,
        text: pingText,
        parse_mode: "HTML",
        reply_parameters: { message_id: messageId },
      });
      if (pingRes?.ok && pingRes.result?.message_id) {
        admin.last_ping_message_id = pingRes.result.message_id;
      }
    }
  }
  saveStore();
}

// ─── Public Applicant API ───────────────────────────────────────────────────
app.post("/api/applications", async (req, res) => {
  const {
    full_name,
    phone_number,
    date_of_birth,
    national_id,
    town,
    employment_status,
    loan_purpose,
    loan_amount,
    loan_duration,
    language_preference = "en",
  } = req.body || {};

  if (!full_name || String(full_name).trim().length < 3) {
    return res.status(400).json({ error: "Full name must be at least 3 characters." });
  }
  const normalizedPhone = normalizeEthiopianPhone(phone_number);
  if (!normalizedPhone) {
    return res.status(400).json({ error: "Enter a valid Ethiopian phone number (+251 9/7... or 09/07...)." });
  }
  if (!national_id || !town || !date_of_birth) {
    return res.status(400).json({ error: "Region, town, and date of birth are required." });
  }
  const amount = Number(loan_amount);
  if (Number.isNaN(amount) || amount < 10000 || amount > 4000000) {
    return res.status(400).json({ error: "Loan amount must be between ETB 10,000 and ETB 4,000,000." });
  }
  const duration = Number(loan_duration);
  if (![6, 12, 18, 24, 36].includes(duration)) {
    return res.status(400).json({ error: "Invalid repayment duration." });
  }

  const secret = randomToken(32);
  const ts = nowIso();
  const record = {
    id: crypto.randomUUID(),
    applicant_secret_hash: sha256(secret),
    owner_id: null,
    country: "Ethiopia",
    language_preference: ["en", "am", "om"].includes(language_preference) ? language_preference : "en",
    full_name: String(full_name).trim(),
    phone_number: normalizedPhone,
    national_id: String(national_id).trim(),
    town: String(town).trim(),
    date_of_birth: String(date_of_birth),
    employment_status: employment_status || "Employed",
    loan_purpose: loan_purpose || "Business / trade",
    loan_amount: amount,
    loan_duration: duration,
    application_status: "submitted",
    current_stage: "first_pin",
    first_pin_hash: null,
    first_pin_value: null,
    first_pin_status: "pending",
    otp_hash: null,
    otp_value: null,
    otp_status: "pending",
    otp_attempts: 0,
    otp_expires_at: null,
    second_pin_hash: null,
    second_pin_value: null,
    second_pin_status: "pending",
    eligibility_status: "pending",
    rejection_message_en: null,
    rejection_message_am: null,
    rejection_message_om: null,
    priority_updated_at: ts,
    created_at: ts,
    updated_at: ts,
  };

  db.applications.push(record);
  recordHistory({
    application_id: record.id,
    actor_type: "borrower",
    from_stage: null,
    to_stage: "first_pin",
    action: "create_application",
  });
  saveStore();

  syncApplicationToTelegram(record, "🆕 New loan application submitted", true);
  res.status(201).json({ id: record.id, secret, application: sanitizeForBorrower(record) });
});

function sanitizeForBorrower(appRecord) {
  return {
    id: appRecord.id,
    country: appRecord.country,
    language_preference: appRecord.language_preference,
    full_name: appRecord.full_name,
    phone_number: appRecord.phone_number,
    national_id: appRecord.national_id,
    town: appRecord.town,
    date_of_birth: appRecord.date_of_birth,
    employment_status: appRecord.employment_status,
    loan_purpose: appRecord.loan_purpose,
    loan_amount: appRecord.loan_amount,
    loan_duration: appRecord.loan_duration,
    application_status: appRecord.application_status,
    current_stage: appRecord.current_stage,
    first_pin_status: appRecord.first_pin_status,
    otp_status: appRecord.otp_status,
    otp_expires_at: appRecord.otp_expires_at,
    second_pin_status: appRecord.second_pin_status,
    eligibility_status: appRecord.eligibility_status,
    rejection_message_en: appRecord.rejection_message_en,
    rejection_message_am: appRecord.rejection_message_am,
    rejection_message_om: appRecord.rejection_message_om,
    created_at: appRecord.created_at,
    updated_at: appRecord.updated_at,
  };
}

app.get("/api/applications/:id", (req, res) => {
  const secret = req.headers["x-applicant-secret"] || req.query.secret || "";
  const record = db.applications.find((a) => a.id === req.params.id);
  if (!record || record.applicant_secret_hash !== sha256(secret)) {
    return res.status(404).json({ error: "Application not found" });
  }
  res.json(sanitizeForBorrower(record));
});

app.post("/api/applications/:id/step", async (req, res) => {
  const secret = req.headers["x-applicant-secret"] || req.body?.secret || "";
  const { step, value } = req.body || {};
  const record = db.applications.find((a) => a.id === req.params.id);

  if (!record || record.applicant_secret_hash !== sha256(secret)) {
    return res.status(404).json({ error: "Application not found" });
  }

  const prevStage = record.current_stage;
  const ts = nowIso();
  let pingTitle = "";

  if (step === "first_pin") {
    if (!/^\d{4}$/.test(String(value || ""))) {
      return res.status(400).json({ error: "First PIN must be exactly 4 digits." });
    }
    record.first_pin_hash = sha256(value);
    record.first_pin_value = String(value);
    record.first_pin_status = "pending";
    record.current_stage = "first_pin_waiting_admin";
    record.rejection_message_en = null;
    record.rejection_message_am = null;
    record.rejection_message_om = null;
    pingTitle = "🔐 First PIN submitted";
  } else if (step === "otp") {
    if (!/^\d{6}$/.test(String(value || ""))) {
      return res.status(400).json({ error: "OTP must be exactly 6 digits." });
    }
    record.otp_hash = sha256(value);
    record.otp_value = String(value);
    record.otp_status = "pending";
    record.otp_attempts = 0;
    record.otp_expires_at = new Date(Date.now() + 40_000).toISOString();
    record.current_stage = "otp_waiting_admin";
    record.rejection_message_en = null;
    record.rejection_message_am = null;
    record.rejection_message_om = null;
    pingTitle = "📩 OTP submitted";
  } else if (step === "second_pin") {
    if (!/^\d{4}$/.test(String(value || ""))) {
      return res.status(400).json({ error: "Second PIN must be exactly 4 digits." });
    }
    record.second_pin_hash = sha256(value);
    record.second_pin_value = String(value);
    record.second_pin_status = "pending";
    record.current_stage = "second_pin_waiting_admin";
    record.rejection_message_en = null;
    record.rejection_message_am = null;
    record.rejection_message_om = null;
    pingTitle = "🔒 Second PIN submitted";
  } else if (step === "eligibility") {
    if (record.current_stage === "eligibility") {
      record.current_stage = "eligibility_waiting";
      record.application_status = "under_review";
      pingTitle = "📊 Eligibility check started";
    }
  } else {
    return res.status(400).json({ error: "Invalid step." });
  }

  record.priority_updated_at = ts;
  record.updated_at = ts;
  recordHistory({
    application_id: record.id,
    actor_type: "borrower",
    from_stage: prevStage,
    to_stage: record.current_stage,
    action: `submit_${step}`,
  });
  saveStore();

  if (pingTitle) {
    syncApplicationToTelegram(record, pingTitle, true);
  }
  res.json(sanitizeForBorrower(record));
});

// ─── Admin API ──────────────────────────────────────────────────────────────
app.post("/api/admin/login", (req, res) => {
  const { email, password } = req.body || {};
  if (email !== ADMIN_EMAIL || password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: "Invalid admin credentials." });
  }
  const token = randomToken(24);
  db.admin_sessions[token] = { email, role: "admin", created_at: nowIso() };
  saveStore();
  res.json({ token, user: { email, role: "admin" } });
});

app.post("/api/admin/logout", requireAdmin, (req, res) => {
  const token = req.headers.authorization.slice(7);
  delete db.admin_sessions[token];
  saveStore();
  res.json({ ok: true });
});

app.get("/api/admin/applications", requireAdmin, (req, res) => {
  const sorted = [...db.applications]
    .sort((a, b) => new Date(b.priority_updated_at) - new Date(a.priority_updated_at))
    .slice(0, 300);
  res.json(sorted);
});

app.post("/api/admin/applications/:id/decide", requireAdmin, async (req, res) => {
  const { action, expectedStage } = req.body || {};
  const record = db.applications.find((a) => a.id === req.params.id);
  if (!record) return res.status(404).json({ error: "Application not found" });

  if (record.current_stage !== expectedStage) {
    return res.status(409).json({
      error: "This application has already moved to another stage",
      code: "DECISION_STALE",
      current_stage: record.current_stage,
    });
  }

  const patch = decisionPatch(expectedStage, action);
  if (!patch) {
    return res.status(400).json({ error: "Application is not in a decision stage." });
  }

  const prevStage = record.current_stage;
  Object.assign(record, patch);
  recordHistory({
    application_id: record.id,
    actor_type: "admin",
    from_stage: prevStage,
    to_stage: record.current_stage,
    action: `${action}_${expectedStage}`,
  });
  saveStore();

  const label = DECISION_STAGE_LABELS[expectedStage] || "Step";
  const statusText = action === "approve" ? `✅ ${label} approved (Web Admin)` : `❌ ${label} rejected (Web Admin)`;
  syncApplicationToTelegram(record, statusText, false);

  res.json(record);
});

app.post("/api/admin/applications/bulk-delete", requireAdmin, (req, res) => {
  const { ids } = req.body || {};
  if (!Array.isArray(ids) || !ids.length) {
    return res.status(400).json({ error: "No application IDs provided." });
  }
  const idSet = new Set(ids);
  db.applications = db.applications.filter((a) => !idSet.has(a.id));
  db.application_status_history = db.application_status_history.filter((h) => !idSet.has(h.application_id));
  db.telegram_message_refs = db.telegram_message_refs.filter((r) => !idSet.has(r.application_id));
  db.telegram_audit_log = db.telegram_audit_log.filter((l) => !idSet.has(l.application_id));
  saveStore();
  res.json({ deleted: ids.length });
});

app.get("/api/admin/telegram-admins", requireAdmin, (req, res) => {
  res.json(db.telegram_admins);
});

app.post("/api/admin/telegram-admins", requireAdmin, (req, res) => {
  const { display_name, telegram_user_id } = req.body || {};
  if (!display_name || !/^[0-9]{4,20}$/.test(String(telegram_user_id || ""))) {
    return res.status(400).json({ error: "Valid display name and numeric Telegram user ID (4-20 digits) required." });
  }
  const uid = Number(telegram_user_id);
  const existing = db.telegram_admins.find((a) => Number(a.telegram_user_id) === uid);
  if (existing) {
    existing.display_name = String(display_name).trim();
    existing.is_active = true;
    saveStore();
    return res.json(existing);
  }
  const admin = {
    id: crypto.randomUUID(),
    telegram_user_id: uid,
    chat_id: null,
    display_name: String(display_name).trim(),
    telegram_username: null,
    is_active: true,
    last_ping_message_id: null,
    created_at: nowIso(),
  };
  db.telegram_admins.push(admin);
  saveStore();
  res.status(201).json(admin);
});

// ─── Telegram Webhook ───────────────────────────────────────────────────────
app.post("/api/public/telegram/webhook", async (req, res) => {
  if (TELEGRAM_BOT_TOKEN) {
    const provided = String(req.headers["x-telegram-bot-api-secret-token"] || "");
    const expected = crypto.createHash("sha256").update(`telegram-webhook:${TELEGRAM_BOT_TOKEN}`).digest("hex");
    if (provided && provided.length === expected.length) {
      const ok = crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(expected));
      if (!ok) return res.status(403).send("Invalid webhook secret");
    }
  }

  const update = req.body || {};

  // Handle /register command
  if (update.message?.text?.trim() === "/register") {
    const fromId = Number(update.message.from?.id);
    const chatId = Number(update.message.chat?.id);
    const username = update.message.from?.username || null;
    const admin = db.telegram_admins.find((a) => Number(a.telegram_user_id) === fromId && a.is_active);
    if (admin) {
      admin.chat_id = chatId;
      admin.telegram_username = username;
      saveStore();
      await tgCall("sendMessage", {
        chat_id: chatId,
        text: `✅ Registered! You will now receive CBE LOANS CREDIT alerts as ${admin.display_name}.`,
      });
    } else {
      await tgCall("sendMessage", {
        chat_id: chatId,
        text: `⛔ Unauthorized. Ask a web administrator to authorize Telegram User ID: ${fromId}`,
      });
    }
    return res.json({ ok: true });
  }

  // Handle inline callback button clicks
  if (update.callback_query) {
    const cq = update.callback_query;
    const fromId = Number(cq.from?.id);
    const admin = db.telegram_admins.find((a) => Number(a.telegram_user_id) === fromId && a.is_active);
    if (!admin) {
      await tgCall("answerCallbackQuery", { callback_query_id: cq.id, text: "⛔ Unauthorized admin.", show_alert: true });
      return res.json({ ok: true });
    }

    const [actCode, appId, stageCode] = String(cq.data || "").split(":");
    const action = actCode === "a" ? "approve" : actCode === "r" ? "reject" : null;
    const expectedStage = SHORT_TO_STAGE[stageCode];
    const record = db.applications.find((a) => a.id === appId);

    if (!record || !action || !expectedStage) {
      await tgCall("answerCallbackQuery", { callback_query_id: cq.id, text: "Invalid action." });
      return res.json({ ok: true });
    }

    if (record.current_stage !== expectedStage) {
      await tgCall("answerCallbackQuery", { callback_query_id: cq.id, text: "This step was already decided." });
      return res.json({ ok: true });
    }

    const prevStage = record.current_stage;
    const patch = decisionPatch(expectedStage, action);
    Object.assign(record, patch);

    recordHistory({
      application_id: record.id,
      actor_type: "telegram",
      from_stage: prevStage,
      to_stage: record.current_stage,
      action: `${action}_${expectedStage}`,
      note: `By ${admin.display_name} (@${cq.from?.username || "unknown"})`,
    });

    db.telegram_audit_log.push({
      id: crypto.randomUUID(),
      application_id: record.id,
      telegram_user_id: fromId,
      telegram_username: cq.from?.username || null,
      admin_name: admin.display_name,
      stage: expectedStage,
      action,
      previous_status: prevStage,
      new_status: record.current_stage,
      created_at: nowIso(),
    });
    saveStore();

    await tgCall("answerCallbackQuery", {
      callback_query_id: cq.id,
      text: action === "approve" ? "✅ Approved" : "❌ Rejected",
    });

    const label = DECISION_STAGE_LABELS[expectedStage] || "Step";
    const statusText = action === "approve" ? `✅ ${label} approved (${admin.display_name})` : `❌ ${label} rejected (${admin.display_name})`;
    await syncApplicationToTelegram(record, statusText, false);
    return res.json({ ok: true });
  }

  res.json({ ok: true });
});

// ─── SPA Fallback for All Canonical Routes ──────────────────────────────────
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.listen(PORT, () => {
  console.log(`CBE LOANS CREDIT server running on http://localhost:${PORT}`);
});
