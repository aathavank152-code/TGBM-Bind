import express from "express";
import cors from "cors";
import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";
import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import { eq, and, desc, sql } from "drizzle-orm";
import {
  pgTable, text, serial, timestamp, integer, numeric, boolean
} from "drizzle-orm/pg-core";
import dotenv from "dotenv";

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ─── DATABASE SCHEMA ────────────────────────────────────────────────────────
const usersTable = pgTable("users", {
  id:           serial("id").primaryKey(),
  username:     text("username").notNull().unique(),
  email:        text("email").notNull().unique(),
  passwordHash: text("password_hash").notNull(),
  balance:      numeric("balance", { precision: 18, scale: 2 }).notNull().default("0"),
  isBlocked:    boolean("is_blocked").notNull().default(false),
  createdAt:    timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt:    timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

const sessionsTable = pgTable("sessions", {
  id:        serial("id").primaryKey(),
  userId:    integer("user_id").notNull(),
  token:     text("token").notNull().unique(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
});

const operationsTable = pgTable("operations", {
  id:            serial("id").primaryKey(),
  userId:        integer("user_id").notNull(),
  operationType: text("operation_type").notNull(),
  status:        text("status").notNull().default("pending"),
  cost:          numeric("cost", { precision: 10, scale: 2 }).notNull(),
  result:        text("result"),
  accessToken:   text("access_token"),
  manualEmail:   text("manual_email"),
  createdAt:     timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

const settingsTable = pgTable("settings", {
  id:        serial("id").primaryKey(),
  key:       text("key").notNull().unique(),
  value:     text("value").notNull(),
  updatedAt: timestamp("updated_at").notNull().defaultNow(),
});

const paymentRequestsTable = pgTable("payment_requests", {
  id:          serial("id").primaryKey(),
  userId:      integer("user_id").notNull(),
  amount:      numeric("amount", { precision: 10, scale: 2 }).notNull(),
  utrNumber:   text("utr_number").notNull(),
  status:      text("status").notNull().default("pending"),
  note:        text("note"),
  createdAt:   timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  resolvedAt:  timestamp("resolved_at", { withTimezone: true }),
});

// ─── DATABASE CONNECTION ─────────────────────────────────────────────────────
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("ERROR: DATABASE_URL environment variable is required.");
  console.error("Set it in .env file: DATABASE_URL=postgresql://user:pass@host:5432/dbname");
  process.exit(1);
}

const client = postgres(DATABASE_URL);
const db = drizzle(client);

// ─── APP SETUP ───────────────────────────────────────────────────────────────
const app = express();
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ─── HELPERS ─────────────────────────────────────────────────────────────────
function hashPassword(password) {
  return crypto.createHash("sha256").update(password + "tamilanda_salt_2024").digest("hex");
}

function generateToken() {
  return crypto.randomBytes(32).toString("hex");
}

async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  const token = authHeader.slice(7);
  const [session] = await db.select().from(sessionsTable).where(eq(sessionsTable.token, token));
  if (!session) { res.status(401).json({ error: "Invalid or expired session" }); return; }
  if (session.expiresAt < new Date()) {
    await db.delete(sessionsTable).where(eq(sessionsTable.token, token));
    res.status(401).json({ error: "Session expired" }); return;
  }
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, session.userId));
  if (!user) { res.status(401).json({ error: "User not found" }); return; }
  if (user.isBlocked) { res.status(403).json({ error: "Your account has been blocked. Contact the administrator." }); return; }
  req.userId = user.id;
  req.user   = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user?.username !== "tamilanda") {
    res.status(403).json({ error: "Admin access required" }); return;
  }
  next();
}

async function garenaGet(url, params) {
  const qs = new URLSearchParams(params).toString();
  const resp = await fetch(`${url}?${qs}`, {
    signal: AbortSignal.timeout(20000),
    headers: { "user-agent": "Mozilla/5.0" },
  });
  const data = await resp.json();
  let ok = data?.success === true;
  if (ok && data?.data?.error) ok = false;
  if (ok && data?.data?.garena_response?.error) ok = false;
  if (ok && data?.error) ok = false;
  return { ok, data };
}

async function garenaFormPost(url, params) {
  const form = new FormData();
  for (const [k, v] of Object.entries(params)) form.append(k, v);
  const resp = await fetch(url, {
    method: "POST",
    body: form,
    signal: AbortSignal.timeout(20000),
    headers: {
      "accept": "*/*",
      "origin": "https://dakkssh-sigma.vercel.app",
      "referer": "https://dakkssh-sigma.vercel.app/dashboard",
      "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
    },
  });
  const data = await resp.json();
  let ok = data?.success === true;
  if (ok && data?.data?.error) ok = false;
  if (ok && data?.data?.garena_response?.error) ok = false;
  if (ok && data?.error) ok = false;
  return { ok, data };
}

function extractError(data) {
  try {
    if (data?.error) {
      const e = data.error;
      if (typeof e === "string") return e;
      if (typeof e === "object") {
        const gr = e?.garena_response;
        if (gr?.error) return gr.error;
        if (e?.message) return e.message;
        if (e?.error) return e.error;
        return JSON.stringify(e);
      }
    }
    if (data?.data?.error) return data.data.error;
    if (data?.data?.garena_response?.error) return data.data.garena_response.error;
    if (data?.message) return data.message;
  } catch {}
  return "Unknown error";
}

async function deductBalance(userId, amount) {
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, userId));
  if (!user) return { success: false, error: "User not found" };
  const current = parseFloat(user.balance);
  if (current < amount) return { success: false, error: "Insufficient balance" };
  await db.update(usersTable).set({ balance: (current - amount).toFixed(2) }).where(eq(usersTable.id, userId));
  return { success: true };
}

async function refundBalance(userId, amount) {
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, userId));
  if (user) {
    const refunded = parseFloat(user.balance) + amount;
    await db.update(usersTable).set({ balance: refunded.toFixed(2) }).where(eq(usersTable.id, userId));
  }
}

// ─── GARENA API ENDPOINTS ────────────────────────────────────────────────────
const CHECK_API               = "https://bindinfocrownx612.lovable.app/check";
const CANCEL_API              = "https://bindcnclcrownx34.vercel.app/cancelbind";
const ADD_BIND_API            = "https://bindcnclcrownx34.vercel.app/bind";
const CONFIRM_BIND_API        = "https://bindcnclcrownx34.vercel.app/confirmbind";
const REBIND_CODE_SEND_OTP    = "https://chngemailcode48.lovable.app/send_otp";
const REBIND_CODE_VERIFY_OTP  = "https://chngemailcode48.lovable.app/verify_otp";
const REBIND_CODE_VERIFY_ID   = "https://chngemailcode48.lovable.app/verify_identity";
const REBIND_CODE_CREATE      = "https://chngemailcode48.lovable.app/create_rebind";
const REBIND_OTP_SEND_OLD     = "https://chngeforgotcrownx72.lovable.app/otp";
const REBIND_OTP_VERIFY_OLD   = "https://chngeforgotcrownx72.lovable.app/verify";
const REBIND_OTP_SEND_NEW     = "https://chngeforgotcrownx72.lovable.app/newotp";
const REBIND_OTP_VERIFY_NEW   = "https://chngeforgotcrownx72.lovable.app/newverify";
const REBIND_OTP_CHANGE       = "https://chngeforgotcrownx72.lovable.app/change";
const UNBIND_CODE_API         = "https://crownxnewkey10010.lovable.app/securityunbind";
const UNBIND_FORGOT_API       = "https://crownxforgotremove23.lovable.app/forgotunbind";
const REVOKE_TOKEN_API        = "https://crownxrevoker73.lovable.app/revoke";
const AUTO_EXTRACT_API        = "https://dakkssh-sigma.vercel.app/auto_extract";
const GARENA_PLATFORM_API     = "https://100067.connect.garena.com/bind/app/platform/info/get";
const GARENA_PLATFORM_MAP     = { 3:"Facebook", 8:"Gmail", 10:"iCloud", 5:"VK", 11:"Twitter", 7:"Huawei" };

const PRICING = {
  rebindCode: 3000, rebindOtp: 3000, cancelEmail: 1500,
  addEmail: 1000,   checkEmail: 500, unbindCode: 1500,
  unbindOtp: 3000,  checkPlatforms: 500, revokeToken: 500,
};

// ─── AUTH ROUTES ──────────────────────────────────────────────────────────────
app.post("/api/auth/login", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) { res.status(400).json({ error: "username and password required" }); return; }
  const passwordHash = hashPassword(password);
  const [user] = await db.select().from(usersTable).where(eq(usersTable.username, username));
  if (user?.isBlocked) {
    res.status(403).json({ error: "Your account has been blocked. Contact the administrator." }); return;
  }
  if (!user || user.passwordHash !== passwordHash) {
    res.status(401).json({ error: "Invalid username or password" }); return;
  }
  const token = generateToken();
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
  await db.insert(sessionsTable).values({ userId: user.id, token, expiresAt });
  res.json({ user: { id: user.id, username: user.username, email: user.email, balance: parseFloat(user.balance), createdAt: user.createdAt.toISOString() }, token });
});

app.post("/api/auth/register", async (req, res) => {
  const { username, password, email } = req.body;
  if (!username || !password || !email) { res.status(400).json({ error: "username, password, and email required" }); return; }
  const [existingUser] = await db.select().from(usersTable).where(eq(usersTable.username, username));
  if (existingUser) { res.status(400).json({ error: "Username already taken" }); return; }
  const [existingEmail] = await db.select().from(usersTable).where(eq(usersTable.email, email));
  if (existingEmail) { res.status(400).json({ error: "Email already registered" }); return; }
  const passwordHash = hashPassword(password);
  try {
    const [user] = await db.insert(usersTable).values({ username, email, passwordHash, balance: "0" }).returning();
    const token = generateToken();
    const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
    await db.insert(sessionsTable).values({ userId: user.id, token, expiresAt });
    res.status(201).json({ user: { id: user.id, username: user.username, email: user.email, balance: parseFloat(user.balance), createdAt: user.createdAt.toISOString() }, token });
  } catch (err) {
    if (err?.code === "23505") { res.status(400).json({ error: "Username or email already registered" }); }
    else { res.status(500).json({ error: "Registration failed" }); }
  }
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  const u = req.user;
  res.json({ id: u.id, username: u.username, email: u.email, balance: parseFloat(u.balance), createdAt: u.createdAt.toISOString() });
});

app.post("/api/auth/logout", requireAuth, async (req, res) => {
  const token = req.headers.authorization.slice(7);
  await db.delete(sessionsTable).where(eq(sessionsTable.token, token));
  res.json({ message: "Logged out successfully" });
});

// ─── BALANCE ROUTES ───────────────────────────────────────────────────────────
const RECHARGE_CODES = {
  "TAMILANDA100": 100, "TAMILANDA500": 500, "TAMILANDA1000": 1000,
  "TAMILANDA5000": 5000, "TAMILANDA9999999": 9999999,
  "DEMO2024": 9999999989999, "ADMIN9999": 9999999989999,
};

app.post("/api/balance/add", requireAuth, async (req, res) => {
  const { code } = req.body;
  if (!code) { res.status(400).json({ error: "code required" }); return; }
  const amount = RECHARGE_CODES[code.toUpperCase()];
  if (!amount) { res.status(400).json({ error: "Invalid recharge code" }); return; }
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, req.userId));
  const newBalance = parseFloat(user.balance) + amount;
  const [updated] = await db.update(usersTable).set({ balance: newBalance.toFixed(2) }).where(eq(usersTable.id, req.userId)).returning();
  res.json({ id: updated.id, username: updated.username, email: updated.email, balance: parseFloat(updated.balance), createdAt: updated.createdAt.toISOString() });
});

// ─── TOKEN ROUTES ─────────────────────────────────────────────────────────────
const GARENA_OAUTH_BASE = "https://auth.garena.com/universal/oauth?platform=8&response_type=code&locale=en-SG&client_id=100067&redirect_uri=https%3A%2F%2Fapi.ff.garena.co.id%2Fauth%2Fauth%2Fcallback_n%3Fsite%3Dhttps%3A%2F%2Fapi-discountstore.gid.recargajogo.com.br%2Foauth%2Fcallback_redirect%2F";
const SOCIAL_AUTH_URLS = {
  facebook: GARENA_OAUTH_BASE + "&socialite_type=facebook",
  gmail:    GARENA_OAUTH_BASE + "&socialite_type=google",
  vk:       GARENA_OAUTH_BASE + "&socialite_type=vk",
  twitter:  GARENA_OAUTH_BASE + "&socialite_type=twitter",
  apple:    GARENA_OAUTH_BASE + "&socialite_type=apple",
};

app.get("/api/tokens/auth-urls", (_req, res) => { res.json(SOCIAL_AUTH_URLS); });

app.post("/api/tokens/auto-extract", async (req, res) => {
  const { url: kiosUrl } = req.body;
  if (!kiosUrl) { res.status(400).json({ error: "url field is required" }); return; }
  try { new URL(kiosUrl); } catch { res.status(400).json({ error: "Invalid URL format" }); return; }
  try {
    const formData = new FormData();
    formData.append("url", kiosUrl);
    const resp = await fetch(AUTO_EXTRACT_API, {
      method: "POST",
      headers: { "accept": "*/*", "origin": "https://dakkssh-sigma.vercel.app", "referer": "https://dakkssh-sigma.vercel.app/dashboard", "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" },
      body: formData, signal: AbortSignal.timeout(20000),
    });
    const data = await resp.json();
    if (!resp.ok || data.status !== "success") { res.status(400).json({ error: data.error || data.message || "Extraction failed" }); return; }
    res.json({ accessToken: data.access_token, nickname: data.nickname !== "Unknown" ? data.nickname : null, uid: data.uid !== "N/A" ? data.uid : null, region: data.region || null });
  } catch (err) {
    if (err?.name === "TimeoutError") { res.status(504).json({ error: "Auto-extract timed out" }); }
    else { res.status(503).json({ error: "Auto-extract unavailable" }); }
  }
});

app.post("/api/tokens/garena-id-login", requireAuth, async (req, res) => {
  const { account, password } = req.body;
  if (!account || !password) { res.status(400).json({ error: "account and password required" }); return; }
  try {
    const resp = await fetch("https://auth.garena.com/api/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (Linux; Android 10) AppleWebKit/537.36 Chrome/120.0.0.0 Mobile Safari/537.36",
        "Origin": "https://auth.garena.com",
        "Referer": "https://auth.garena.com/universal/oauth?platform=8&response_type=code&locale=en-SG&client_id=100067",
      },
      body: JSON.stringify({ account, password, app_id: 100067, redirect_uri: "https://api.ff.garena.co.id/auth/auth/callback_n" }),
      signal: AbortSignal.timeout(15000),
    });
    const data = await resp.json();
    const token = data.access_token || data.eat || data.token || null;
    const code  = data.code || null;
    if (token) {
      return res.json({ accessToken: token, nickname: data.nickname || null, uid: data.uid || null });
    }
    if (code) {
      return res.json({ accessToken: code, nickname: data.nickname || null, uid: data.uid || null });
    }
    const errMsg = data.message || data.error || data.msg || (data.status === "fail" ? "Invalid username or password" : null) || "Login failed — check your credentials";
    res.status(401).json({ error: errMsg });
  } catch (err) {
    if (err?.name === "TimeoutError") { res.status(504).json({ error: "Garena login timed out — try again" }); }
    else { res.status(503).json({ error: "Garena login service unavailable" }); }
  }
});

app.post("/api/tokens/extract", (req, res) => {
  const { callbackUrl } = req.body;
  if (!callbackUrl) { res.status(400).json({ error: "callbackUrl required" }); return; }
  try {
    const url = new URL(callbackUrl);
    const params = url.searchParams;

    // Also parse hash fragment (used by response_type=token flow, e.g. kiosgamer redirect)
    const hashParams = new URLSearchParams(url.hash.replace(/^#/, ""));

    const eat         = params.get("eat")          || hashParams.get("eat");
    const code        = params.get("code")         || hashParams.get("code");
    const directToken = params.get("access_token") || hashParams.get("access_token")
                     || params.get("token")        || hashParams.get("token");

    const accountId = params.get("account_id") || hashParams.get("account_id")
                   || params.get("uid")         || hashParams.get("uid") || null;
    const nickname  = params.get("nickname")    || hashParams.get("nickname") || null;
    const region    = params.get("region")      || hashParams.get("region")   || null;
    const meta = {
      ...(accountId ? { accountId } : {}),
      ...(nickname  ? { nickname }  : {}),
      ...(region    ? { region }    : {}),
    };

    const platform = callbackUrl.includes("recargajogo") ? "Garena"
                   : callbackUrl.includes("kiosgamer")  ? "Kiosgamer"
                   : callbackUrl.includes("facebook")   ? "Facebook"
                   : callbackUrl.includes("google")     ? "Gmail"
                   : "Garena";

    if (eat)         { res.json({ accessToken: eat, platform, ...meta }); return; }
    if (directToken) { res.json({ accessToken: directToken, platform, ...meta }); return; }
    if (code)        { res.json({ accessToken: code, platform, ...meta }); return; }

    res.status(400).json({ error: "No access token found in URL. After login, copy the full URL from the address bar (including everything after #) and paste it here." });
  } catch { res.status(400).json({ error: "Invalid URL format" }); }
});

// ─── OPERATIONS ROUTES ────────────────────────────────────────────────────────

// 1. Check Recovery Email (₹500) — uses bindinfocrownx612.lovable.app/check (GET)
app.post("/api/operations/check-recovery-email", requireAuth, async (req, res) => {
  const { accessToken } = req.body;
  if (!accessToken) { res.status(400).json({ error: "accessToken required" }); return; }
  const deduct = await deductBalance(req.userId, PRICING.checkEmail);
  if (!deduct.success) { res.status(402).json({ error: deduct.error }); return; }
  try {
    const result = await garenaGet(CHECK_API, { access_token: accessToken });
    if (!result.ok) { await refundBalance(req.userId, PRICING.checkEmail); res.status(400).json({ error: extractError(result.data) || "Invalid access token." }); return; }
    // bindinfocrownx612 returns data inside .data or at root
    const inner = result.data?.data ? result.data.data : result.data || {};
    const email = inner.current_email || inner.email || null;
    const emailToBe = inner.email_to_be || inner.pending_email || null;
    const isBound = !!(email) || (inner.result === 1) || (inner.status_code === 1);
    const countdown = inner.countdown_human || inner.request_exec_countdown || null;
    const countdownSec = inner.countdown_seconds || inner.request_exec_countdown || null;
    const status = inner.status || (isBound ? "Recovery email found" : "No recovery email set");
    const summary = inner.summary || null;
    await db.insert(operationsTable).values({ userId: req.userId, operationType: "check_recovery_email", status: "completed", cost: PRICING.checkEmail.toString(), result: email || (isBound ? "email_bound" : "no_email_bound"), accessToken });
    res.json({
      success: true,
      email,
      email_to_be: emailToBe,
      mobile: inner.mobile || inner.mobile_to_be || null,
      isBound,
      countdown,
      status,
      status_code: inner.status_code ?? null,
      summary,
      countdown_seconds: countdownSec,
      result_code: inner.result ?? null,
      noEmailBound: !isBound,
    });
  } catch (e) { await refundBalance(req.userId, PRICING.checkEmail); res.status(503).json({ error: "Service unavailable: " + e.message }); }
});

// 2. Cancel Recovery Email (₹1500)
app.post("/api/operations/cancel-recovery-email", requireAuth, async (req, res) => {
  const { accessToken } = req.body;
  if (!accessToken) { res.status(400).json({ error: "accessToken required" }); return; }
  const deduct = await deductBalance(req.userId, PRICING.cancelEmail);
  if (!deduct.success) { res.status(402).json({ error: deduct.error }); return; }
  try {
    const result = await garenaGet(CANCEL_API, { access_token: accessToken });
    if (!result.ok) { await refundBalance(req.userId, PRICING.cancelEmail); res.status(400).json({ error: extractError(result.data) || "Cancel failed." }); return; }
    await db.insert(operationsTable).values({ userId: req.userId, operationType: "cancel_recovery_email", status: "completed", cost: PRICING.cancelEmail.toString(), result: "Recovery email cancelled" });
    res.json({ success: true, message: "Recovery email cancelled successfully." });
  } catch { await refundBalance(req.userId, PRICING.cancelEmail); res.status(503).json({ error: "Service unavailable" }); }
});

// 3. Add Recovery Email — Step 1: Send OTP (₹1000)
app.post("/api/operations/add-recovery-email", requireAuth, async (req, res) => {
  const { accessToken, email } = req.body;
  if (!accessToken || !email) { res.status(400).json({ error: "accessToken and email required" }); return; }
  const deduct = await deductBalance(req.userId, PRICING.addEmail);
  if (!deduct.success) { res.status(402).json({ error: deduct.error }); return; }
  try {
    const result = await garenaGet(ADD_BIND_API, { access_token: accessToken, email });
    if (!result.ok) { await refundBalance(req.userId, PRICING.addEmail); res.status(400).json({ error: extractError(result.data) || "Failed to initiate email add." }); return; }
    await db.insert(operationsTable).values({ userId: req.userId, operationType: "add_recovery_email", status: "processing", cost: PRICING.addEmail.toString(), result: `OTP sent to ${email}`, accessToken });
    res.json({ success: true, otpSent: true, message: `OTP sent to ${email}. Enter OTP and security code to complete.` });
  } catch { await refundBalance(req.userId, PRICING.addEmail); res.status(503).json({ error: "Service unavailable" }); }
});

// 3b. Add Recovery Email — Step 2: Verify OTP (free)
app.post("/api/operations/verify-email", requireAuth, async (req, res) => {
  const { accessToken, email, otp, securityCode } = req.body;
  if (!accessToken || !email || !otp || !securityCode) { res.status(400).json({ error: "accessToken, email, otp, and securityCode required" }); return; }
  try {
    const result = await garenaGet(CONFIRM_BIND_API, { access_token: accessToken, email, otp, security_code: securityCode });
    if (!result.ok) { res.status(400).json({ error: extractError(result.data) || "Verification failed." }); return; }
    await db.update(operationsTable).set({ status: "completed", result: `${email} added successfully` }).where(and(eq(operationsTable.userId, req.userId), eq(operationsTable.operationType, "add_recovery_email"), eq(operationsTable.status, "processing")));
    res.json({ success: true, message: `${email} successfully added as recovery email!` });
  } catch { res.status(503).json({ error: "Service unavailable" }); }
});

// 4. Rebind with Security Code — Step 1: Send OTP (free)
app.post("/api/operations/send-otp", requireAuth, async (req, res) => {
  const { accessToken, email } = req.body;
  if (!accessToken || !email) { res.status(400).json({ error: "accessToken and email required" }); return; }
  try {
    const result = await garenaGet(REBIND_CODE_SEND_OTP, { access_token: accessToken, email });
    if (!result.ok) { res.status(400).json({ error: extractError(result.data) || "Failed to send OTP." }); return; }
    res.json({ success: true, message: `OTP sent to ${email}.` });
  } catch { res.status(503).json({ error: "Service unavailable" }); }
});

// 4b. Rebind with Security Code — Step 2: Verify + Create (₹3000)
app.post("/api/operations/rebind-email-code", requireAuth, async (req, res) => {
  const { accessToken, newEmail, otp, securityCode } = req.body;
  if (!accessToken || !newEmail || !otp || !securityCode) { res.status(400).json({ error: "accessToken, newEmail, otp, and securityCode required" }); return; }
  const deduct = await deductBalance(req.userId, PRICING.rebindCode);
  if (!deduct.success) { res.status(402).json({ error: deduct.error }); return; }
  try {
    const verifyOtp = await garenaGet(REBIND_CODE_VERIFY_OTP, { access_token: accessToken, email: newEmail, otp });
    if (!verifyOtp.ok) { await refundBalance(req.userId, PRICING.rebindCode); res.status(400).json({ error: extractError(verifyOtp.data) || "OTP verification failed." }); return; }
    const verifierToken = verifyOtp.data?.verifier_token || verifyOtp.data?.data?.verifier_token;
    if (!verifierToken) { await refundBalance(req.userId, PRICING.rebindCode); res.status(400).json({ error: "Could not get verifier token." }); return; }
    const verifyId = await garenaGet(REBIND_CODE_VERIFY_ID, { access_token: accessToken, code: securityCode });
    if (!verifyId.ok) { await refundBalance(req.userId, PRICING.rebindCode); res.status(400).json({ error: extractError(verifyId.data) || "Security code verification failed." }); return; }
    const identityToken = verifyId.data?.identity_token || verifyId.data?.data?.identity_token;
    if (!identityToken) { await refundBalance(req.userId, PRICING.rebindCode); res.status(400).json({ error: "Could not get identity token." }); return; }
    const createRebind = await garenaGet(REBIND_CODE_CREATE, { access_token: accessToken, email: newEmail, identity_token: identityToken, verifier_token: verifierToken });
    if (!createRebind.ok) { await refundBalance(req.userId, PRICING.rebindCode); res.status(400).json({ error: extractError(createRebind.data) || "Rebind creation failed." }); return; }
    await db.insert(operationsTable).values({ userId: req.userId, operationType: "rebind_email_code", status: "completed", cost: PRICING.rebindCode.toString(), result: `Rebound to ${newEmail}` });
    res.json({ success: true, message: `Email successfully rebound to ${newEmail}!` });
  } catch { await refundBalance(req.userId, PRICING.rebindCode); res.status(503).json({ error: "Service unavailable" }); }
});

// 5. Rebind with OTP — Step 1: Send OTP to current email (free)
app.post("/api/operations/rebind-otp/send-old-otp", requireAuth, async (req, res) => {
  const { accessToken, currentEmail } = req.body;
  if (!accessToken || !currentEmail) { res.status(400).json({ error: "accessToken and currentEmail required" }); return; }
  try {
    const result = await garenaGet(REBIND_OTP_SEND_OLD, { access_token: accessToken, current_email: currentEmail });
    if (!result.ok) { res.status(400).json({ error: extractError(result.data) || "Failed to send OTP." }); return; }
    res.json({ success: true, message: `OTP sent to ${currentEmail}.` });
  } catch { res.status(503).json({ error: "Service unavailable" }); }
});

// 5b. Rebind with OTP — Step 2: Verify old OTP + Send new OTP (free)
app.post("/api/operations/rebind-otp/verify-and-send-new", requireAuth, async (req, res) => {
  const { accessToken, currentEmail, oldOtp, newEmail } = req.body;
  if (!accessToken || !currentEmail || !oldOtp || !newEmail) { res.status(400).json({ error: "accessToken, currentEmail, oldOtp, and newEmail required" }); return; }
  try {
    const verifyOld = await garenaGet(REBIND_OTP_VERIFY_OLD, { access_token: accessToken, current_email: currentEmail, otp: oldOtp });
    if (!verifyOld.ok) { res.status(400).json({ error: extractError(verifyOld.data) || "Old OTP verification failed." }); return; }
    const identityToken = verifyOld.data?.identity_token || verifyOld.data?.data?.identity_token;
    if (!identityToken) { res.status(400).json({ error: "Could not get identity token." }); return; }
    const sendNew = await garenaGet(REBIND_OTP_SEND_NEW, { access_token: accessToken, new_email: newEmail });
    if (!sendNew.ok) { res.status(400).json({ error: extractError(sendNew.data) || "Failed to send OTP to new email." }); return; }
    res.json({ success: true, identityToken, message: `OTP sent to ${newEmail}.` });
  } catch { res.status(503).json({ error: "Service unavailable" }); }
});

// 5c. Rebind with OTP — Step 3: Verify new OTP + Complete (₹3000)
app.post("/api/operations/rebind-email-otp", requireAuth, async (req, res) => {
  const { accessToken, newEmail, newOtp, identityToken } = req.body;
  if (!accessToken || !newEmail || !newOtp || !identityToken) { res.status(400).json({ error: "accessToken, newEmail, newOtp, and identityToken required" }); return; }
  const deduct = await deductBalance(req.userId, PRICING.rebindOtp);
  if (!deduct.success) { res.status(402).json({ error: deduct.error }); return; }
  try {
    const verifyNew = await garenaGet(REBIND_OTP_VERIFY_NEW, { access_token: accessToken, new_email: newEmail, otp: newOtp });
    if (!verifyNew.ok) { await refundBalance(req.userId, PRICING.rebindOtp); res.status(400).json({ error: extractError(verifyNew.data) || "New OTP verification failed." }); return; }
    const verifierToken = verifyNew.data?.verifier_token || verifyNew.data?.data?.verifier_token;
    if (!verifierToken) { await refundBalance(req.userId, PRICING.rebindOtp); res.status(400).json({ error: "Could not get verifier token." }); return; }
    const change = await garenaGet(REBIND_OTP_CHANGE, { access_token: accessToken, new_email: newEmail, identity_token: identityToken, verifier_token: verifierToken });
    if (!change.ok) { await refundBalance(req.userId, PRICING.rebindOtp); res.status(400).json({ error: extractError(change.data) || "Rebind failed." }); return; }
    await db.insert(operationsTable).values({ userId: req.userId, operationType: "rebind_email_otp", status: "completed", cost: PRICING.rebindOtp.toString(), result: `Rebound to ${newEmail}` });
    res.json({ success: true, message: `Email successfully rebound to ${newEmail}!` });
  } catch { await refundBalance(req.userId, PRICING.rebindOtp); res.status(503).json({ error: "Service unavailable" }); }
});

// 6. Unbind with Security Code (₹1500)
app.post("/api/operations/unbind-with-code", requireAuth, async (req, res) => {
  const { accessToken, securityCode } = req.body;
  if (!accessToken || !securityCode) { res.status(400).json({ error: "accessToken and securityCode required" }); return; }
  const deduct = await deductBalance(req.userId, PRICING.unbindCode);
  if (!deduct.success) { res.status(402).json({ error: deduct.error }); return; }
  try {
    const result = await garenaGet(UNBIND_CODE_API, { access_token: accessToken, security_code: securityCode });
    if (!result.ok) { await refundBalance(req.userId, PRICING.unbindCode); res.status(400).json({ error: extractError(result.data) || "Unbind failed." }); return; }
    await db.insert(operationsTable).values({ userId: req.userId, operationType: "unbind_with_code", status: "completed", cost: PRICING.unbindCode.toString(), result: "Unbind request created — 15-day timer started" });
    res.json({ success: true, message: "Unbind request created! 15-day timer started." });
  } catch { await refundBalance(req.userId, PRICING.unbindCode); res.status(503).json({ error: "Service unavailable" }); }
});

// 7. Unbind without Security Code — Step 1: Send OTP (free)
app.post("/api/operations/unbind-otp/send-otp", requireAuth, async (req, res) => {
  const { accessToken, currentEmail } = req.body;
  if (!accessToken || !currentEmail) { res.status(400).json({ error: "accessToken and currentEmail required" }); return; }
  try {
    const result = await garenaGet(REBIND_OTP_SEND_OLD, { access_token: accessToken, current_email: currentEmail });
    if (!result.ok) { res.status(400).json({ error: extractError(result.data) || "Failed to send OTP." }); return; }
    res.json({ success: true, message: `OTP sent to ${currentEmail}.` });
  } catch { res.status(503).json({ error: "Service unavailable" }); }
});

// 7b. Unbind without Security Code — Step 2: Verify OTP + Create Unbind (₹3000)
app.post("/api/operations/unbind-email-otp", requireAuth, async (req, res) => {
  const { accessToken, currentEmail, otp } = req.body;
  if (!accessToken || !currentEmail || !otp) { res.status(400).json({ error: "accessToken, currentEmail, and otp required" }); return; }
  const deduct = await deductBalance(req.userId, PRICING.unbindOtp);
  if (!deduct.success) { res.status(402).json({ error: deduct.error }); return; }
  try {
    const verifyOld = await garenaGet(REBIND_OTP_VERIFY_OLD, { access_token: accessToken, current_email: currentEmail, otp });
    if (!verifyOld.ok) { await refundBalance(req.userId, PRICING.unbindOtp); res.status(400).json({ error: extractError(verifyOld.data) || "OTP verification failed." }); return; }
    const identityToken = verifyOld.data?.identity_token || verifyOld.data?.data?.identity_token;
    if (!identityToken) { await refundBalance(req.userId, PRICING.unbindOtp); res.status(400).json({ error: "Could not get identity token." }); return; }
    const createUnbind = await garenaGet(UNBIND_FORGOT_API, { access_token: accessToken, identity_token: identityToken });
    if (!createUnbind.ok) { await refundBalance(req.userId, PRICING.unbindOtp); res.status(400).json({ error: extractError(createUnbind.data) || "Failed to create unbind request." }); return; }
    await db.insert(operationsTable).values({ userId: req.userId, operationType: "unbind_without_code", status: "completed", cost: PRICING.unbindOtp.toString(), result: "Unbind request created — 15-day timer started" });
    res.json({ success: true, message: "Unbind request created! 15-day timer started." });
  } catch { await refundBalance(req.userId, PRICING.unbindOtp); res.status(503).json({ error: "Service unavailable" }); }
});

// 8. Check Platform Links (₹500)
app.post("/api/operations/check-platforms", requireAuth, async (req, res) => {
  const { accessToken } = req.body;
  if (!accessToken) { res.status(400).json({ error: "accessToken required" }); return; }
  const deduct = await deductBalance(req.userId, PRICING.checkPlatforms);
  if (!deduct.success) { res.status(402).json({ error: deduct.error }); return; }
  try {
    const qs = new URLSearchParams({ access_token: accessToken }).toString();
    const resp = await fetch(`${GARENA_PLATFORM_API}?${qs}`, {
      signal: AbortSignal.timeout(20000),
      headers: {
        "User-Agent": "GarenaMSDK/4.0.19P9(Redmi Note 5 ;Android 9;en;US;)",
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "If-Modified-Since": "Sun, 18 May 2025 09:37:03 GMT"
      }
    });
    const data = await resp.json();
    if (!resp.ok || data?.error) {
      await refundBalance(req.userId, PRICING.checkPlatforms);
      res.status(400).json({ error: data?.error || data?.errmsg || "Failed to fetch platform info." }); return;
    }
    // Python script reads bounded_accounts and available_platforms directly
    const bounded = data?.bounded_accounts || data?.data?.bounded_accounts || [];
    const platforms = bounded.map(p => ({
      id: p.platform,
      name: GARENA_PLATFORM_MAP[p.platform] || `Platform ${p.platform}`,
      linked: true,
      email: p.user_info?.email || null,
      nickname: p.user_info?.nickname || null,
      uid: p.uid || null,
    }));
    await db.insert(operationsTable).values({ userId: req.userId, operationType: "check_platforms", status: "completed", cost: PRICING.checkPlatforms.toString(), result: `${platforms.length} platforms found`, accessToken });
    res.json({ success: true, platforms, raw: data });
  } catch (e) { await refundBalance(req.userId, PRICING.checkPlatforms); res.status(503).json({ error: "Service unavailable: " + e.message }); }
});

// 9. Revoke Token (₹500)
app.post("/api/operations/revoke-token", requireAuth, async (req, res) => {
  const { accessToken } = req.body;
  if (!accessToken) { res.status(400).json({ error: "accessToken required" }); return; }
  const deduct = await deductBalance(req.userId, PRICING.revokeToken);
  if (!deduct.success) { res.status(402).json({ error: deduct.error }); return; }
  try {
    const result = await garenaGet(REVOKE_TOKEN_API, { access_token: accessToken });
    if (!result.ok) { await refundBalance(req.userId, PRICING.revokeToken); res.status(400).json({ error: extractError(result.data) || "Revoke failed." }); return; }
    await db.insert(operationsTable).values({ userId: req.userId, operationType: "revoke_token", status: "completed", cost: PRICING.revokeToken.toString(), result: "Token revoked successfully", accessToken });
    res.json({ success: true, message: "Token revoked successfully!" });
  } catch { await refundBalance(req.userId, PRICING.revokeToken); res.status(503).json({ error: "Service unavailable" }); }
});

// Operation history
app.get("/api/operations/history", requireAuth, async (req, res) => {
  const ops = await db.select().from(operationsTable).where(eq(operationsTable.userId, req.userId)).orderBy(desc(operationsTable.createdAt)).limit(50);
  res.json(ops.map(op => ({ ...op, cost: parseFloat(op.cost ?? "0") })));
});

// ─── ADMIN ROUTES ─────────────────────────────────────────────────────────────
app.get("/api/admin/stats", requireAuth, requireAdmin, async (req, res) => {
  const [userCount] = await db.select({ count: sql`count(*)::int` }).from(usersTable);
  const [opCount] = await db.select({ count: sql`count(*)::int` }).from(operationsTable);
  const [revenue] = await db.select({ total: sql`coalesce(sum(cost), 0)` }).from(operationsTable).where(eq(operationsTable.status, "success"));
  const recentOps = await db.select().from(operationsTable).orderBy(desc(operationsTable.createdAt)).limit(5);
  res.json({ totalUsers: userCount.count, totalOperations: opCount.count, totalRevenue: parseFloat(revenue.total), recentOperations: recentOps });
});

app.get("/api/admin/users", requireAuth, requireAdmin, async (req, res) => {
  const users = await db.select({ id: usersTable.id, username: usersTable.username, email: usersTable.email, balance: usersTable.balance, isBlocked: usersTable.isBlocked, createdAt: usersTable.createdAt }).from(usersTable).orderBy(desc(usersTable.createdAt));
  res.json(users.map(u => ({ ...u, balance: parseFloat(u.balance) })));
});

app.post("/api/admin/users/:id/block", requireAuth, requireAdmin, async (req, res) => {
  const userId = parseInt(req.params.id);
  if (isNaN(userId)) { res.status(400).json({ error: "Invalid user id" }); return; }
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, userId));
  if (!user) { res.status(404).json({ error: "User not found" }); return; }
  if (user.username === "tamilanda") { res.status(400).json({ error: "Cannot block the admin account" }); return; }
  await db.update(usersTable).set({ isBlocked: true, updatedAt: new Date() }).where(eq(usersTable.id, userId));
  await db.delete(sessionsTable).where(eq(sessionsTable.userId, userId));
  res.json({ message: "User blocked successfully" });
});

app.post("/api/admin/users/:id/unblock", requireAuth, requireAdmin, async (req, res) => {
  const userId = parseInt(req.params.id);
  if (isNaN(userId)) { res.status(400).json({ error: "Invalid user id" }); return; }
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, userId));
  if (!user) { res.status(404).json({ error: "User not found" }); return; }
  await db.update(usersTable).set({ isBlocked: false, updatedAt: new Date() }).where(eq(usersTable.id, userId));
  res.json({ message: "User unblocked successfully" });
});

app.post("/api/admin/users/:id/reset-password", requireAuth, requireAdmin, async (req, res) => {
  const userId = parseInt(req.params.id);
  const newPassword = typeof req.body.newPassword === "string" ? req.body.newPassword : "";
  if (isNaN(userId)) { res.status(400).json({ error: "Invalid user id" }); return; }
  if (newPassword.length < 8) { res.status(400).json({ error: "New password must be at least 8 characters" }); return; }
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, userId));
  if (!user) { res.status(404).json({ error: "User not found" }); return; }
  if (user.username === "tamilanda") { res.status(400).json({ error: "Use the normal admin password flow for the admin account" }); return; }
  await db.update(usersTable).set({ passwordHash: hashPassword(newPassword), updatedAt: new Date() }).where(eq(usersTable.id, userId));
  await db.delete(sessionsTable).where(eq(sessionsTable.userId, userId));
  res.json({ message: "Password reset successfully. The user must log in again." });
});

app.put("/api/admin/users/:id/balance", requireAuth, requireAdmin, async (req, res) => {
  const userId = parseInt(req.params.id);
  if (isNaN(userId)) { res.status(400).json({ error: "Invalid user id" }); return; }
  const balance = parseFloat(req.body.balance);
  if (isNaN(balance) || balance < 0) { res.status(400).json({ error: "Invalid balance" }); return; }
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, userId));
  if (!user) { res.status(404).json({ error: "User not found" }); return; }
  if (user.username === "tamilanda") { res.status(400).json({ error: "Cannot modify admin balance" }); return; }
  const [updated] = await db.update(usersTable).set({ balance: balance.toFixed(2) }).where(eq(usersTable.id, userId)).returning();
  res.json({ id: updated.id, username: updated.username, balance: parseFloat(updated.balance) });
});

app.post("/api/admin/users/:id/credit", requireAuth, requireAdmin, async (req, res) => {
  const userId = parseInt(req.params.id);
  if (isNaN(userId)) { res.status(400).json({ error: "Invalid user id" }); return; }
  const amount = parseFloat(req.body.amount);
  if (isNaN(amount)) { res.status(400).json({ error: "Invalid amount" }); return; }
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, userId));
  if (!user) { res.status(404).json({ error: "User not found" }); return; }
  const newBalance = Math.max(0, parseFloat(user.balance) + amount);
  const [updated] = await db.update(usersTable).set({ balance: newBalance.toFixed(2) }).where(eq(usersTable.id, userId)).returning();
  res.json({ id: updated.id, username: updated.username, balance: parseFloat(updated.balance) });
});

app.delete("/api/admin/users/:id", requireAuth, requireAdmin, async (req, res) => {
  const userId = parseInt(req.params.id);
  if (isNaN(userId)) { res.status(400).json({ error: "Invalid user id" }); return; }
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, userId));
  if (!user) { res.status(404).json({ error: "User not found" }); return; }
  if (user.username === "tamilanda") { res.status(400).json({ error: "Cannot delete admin account" }); return; }
  await db.delete(usersTable).where(eq(usersTable.id, userId));
  res.json({ message: "User deleted successfully" });
});

app.get("/api/admin/operations", requireAuth, requireAdmin, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit) || 50, 100);
  const offset = parseInt(req.query.offset) || 0;
  const ops = await db.select({ id: operationsTable.id, userId: operationsTable.userId, username: usersTable.username, operationType: operationsTable.operationType, status: operationsTable.status, cost: operationsTable.cost, result: operationsTable.result, createdAt: operationsTable.createdAt }).from(operationsTable).leftJoin(usersTable, eq(operationsTable.userId, usersTable.id)).orderBy(desc(operationsTable.createdAt)).limit(limit).offset(offset);
  res.json(ops.map(op => ({ ...op, cost: parseFloat(op.cost ?? "0") })));
});

// ─── UPI SETTINGS ─────────────────────────────────────────────────────────────
app.get("/api/settings/upi", async (_req, res) => {
  const [row] = await db.select().from(settingsTable).where(eq(settingsTable.key, "upi_id"));
  res.json({ upiId: row?.value || null });
});

app.put("/api/admin/settings/upi", requireAuth, requireAdmin, async (req, res) => {
  const { upiId } = req.body;
  if (!upiId || typeof upiId !== "string") { res.status(400).json({ error: "upiId required" }); return; }
  await db.insert(settingsTable).values({ key: "upi_id", value: upiId.trim() })
    .onConflictDoUpdate({ target: settingsTable.key, set: { value: upiId.trim(), updatedAt: new Date() } });
  res.json({ upiId: upiId.trim() });
});

// ─── PAYMENT REQUEST ROUTES ───────────────────────────────────────────────────
app.post("/api/payments/submit", requireAuth, async (req, res) => {
  const { amount, utrNumber } = req.body;
  const amt = parseFloat(amount);
  if (!amount || isNaN(amt) || amt <= 0) { res.status(400).json({ error: "Valid amount required" }); return; }
  if (!utrNumber || utrNumber.toString().trim().length < 6) { res.status(400).json({ error: "Valid UTR/Transaction ID required (min 6 chars)" }); return; }
  // Check for duplicate UTR
  const [dup] = await db.select().from(paymentRequestsTable).where(eq(paymentRequestsTable.utrNumber, utrNumber.toString().trim()));
  if (dup) { res.status(400).json({ error: "This UTR/Transaction ID has already been submitted." }); return; }
  const [req2] = await db.insert(paymentRequestsTable).values({
    userId: req.userId,
    amount: amt.toFixed(2),
    utrNumber: utrNumber.toString().trim(),
    status: "pending",
  }).returning();
  res.status(201).json({ success: true, id: req2.id, amount: parseFloat(req2.amount), status: req2.status });
});

app.get("/api/payments/my-requests", requireAuth, async (req, res) => {
  const rows = await db.select().from(paymentRequestsTable)
    .where(eq(paymentRequestsTable.userId, req.userId))
    .orderBy(desc(paymentRequestsTable.createdAt))
    .limit(20);
  res.json(rows.map(r => ({ ...r, amount: parseFloat(r.amount) })));
});

app.get("/api/admin/payments", requireAuth, requireAdmin, async (req, res) => {
  const status = req.query.status;
  let query = db.select({
    id: paymentRequestsTable.id,
    userId: paymentRequestsTable.userId,
    username: usersTable.username,
    amount: paymentRequestsTable.amount,
    utrNumber: paymentRequestsTable.utrNumber,
    status: paymentRequestsTable.status,
    note: paymentRequestsTable.note,
    createdAt: paymentRequestsTable.createdAt,
    resolvedAt: paymentRequestsTable.resolvedAt,
  }).from(paymentRequestsTable)
    .leftJoin(usersTable, eq(paymentRequestsTable.userId, usersTable.id))
    .orderBy(desc(paymentRequestsTable.createdAt))
    .limit(100);
  const rows = await (status ? query.where(eq(paymentRequestsTable.status, status)) : query);
  res.json(rows.map(r => ({ ...r, amount: parseFloat(r.amount) })));
});

app.post("/api/admin/payments/:id/approve", requireAuth, requireAdmin, async (req, res) => {
  const prId = parseInt(req.params.id);
  if (isNaN(prId)) { res.status(400).json({ error: "Invalid id" }); return; }
  const [pr] = await db.select().from(paymentRequestsTable).where(eq(paymentRequestsTable.id, prId));
  if (!pr) { res.status(404).json({ error: "Request not found" }); return; }
  if (pr.status !== "pending") { res.status(400).json({ error: `Already ${pr.status}` }); return; }
  const amt = parseFloat(pr.amount);
  const [user] = await db.select().from(usersTable).where(eq(usersTable.id, pr.userId));
  if (!user) { res.status(404).json({ error: "User not found" }); return; }
  const newBal = (parseFloat(user.balance) + amt).toFixed(2);
  await db.update(usersTable).set({ balance: newBal }).where(eq(usersTable.id, pr.userId));
  await db.update(paymentRequestsTable).set({ status: "approved", resolvedAt: new Date() }).where(eq(paymentRequestsTable.id, prId));
  res.json({ success: true, creditedAmount: amt, newBalance: parseFloat(newBal), username: user.username });
});

app.post("/api/admin/payments/:id/reject", requireAuth, requireAdmin, async (req, res) => {
  const prId = parseInt(req.params.id);
  if (isNaN(prId)) { res.status(400).json({ error: "Invalid id" }); return; }
  const note = req.body.note || "";
  const [pr] = await db.select().from(paymentRequestsTable).where(eq(paymentRequestsTable.id, prId));
  if (!pr) { res.status(404).json({ error: "Request not found" }); return; }
  if (pr.status !== "pending") { res.status(400).json({ error: `Already ${pr.status}` }); return; }
  await db.update(paymentRequestsTable).set({ status: "rejected", note, resolvedAt: new Date() }).where(eq(paymentRequestsTable.id, prId));
  res.json({ success: true });
});

app.get("/api/health", (_req, res) => { res.json({ status: "ok", timestamp: new Date().toISOString() }); });

// ─── SERVE FRONTEND ───────────────────────────────────────────────────────────
const publicDir = path.join(__dirname, "public");
app.use(express.static(publicDir));
app.get("*", (_req, res) => {
  res.sendFile(path.join(publicDir, "index.html"));
});

// ─── AUTO INITIALIZE DATABASE (tables + admin) ────────────────────────────────
async function initializeDatabase() {
  try {
    // Create all tables if they don't exist
    await client`
      CREATE TABLE IF NOT EXISTS users (
        id           SERIAL PRIMARY KEY,
        username     TEXT NOT NULL UNIQUE,
        email        TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        balance      NUMERIC(18,2) NOT NULL DEFAULT 0,
        is_blocked   BOOLEAN NOT NULL DEFAULT FALSE,
        created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `;
    await client`ALTER TABLE users ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN NOT NULL DEFAULT FALSE`;
    await client`
      CREATE TABLE IF NOT EXISTS sessions (
        id         SERIAL PRIMARY KEY,
        user_id    INTEGER NOT NULL,
        token      TEXT NOT NULL UNIQUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        expires_at TIMESTAMPTZ NOT NULL
      )
    `;
    await client`
      CREATE TABLE IF NOT EXISTS operations (
        id             SERIAL PRIMARY KEY,
        user_id        INTEGER NOT NULL,
        operation_type TEXT NOT NULL,
        status         TEXT NOT NULL DEFAULT 'pending',
        cost           NUMERIC(10,2) NOT NULL,
        result         TEXT,
        access_token   TEXT,
        manual_email   TEXT,
        created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `;
    await client`
      CREATE TABLE IF NOT EXISTS settings (
        id         SERIAL PRIMARY KEY,
        key        TEXT NOT NULL UNIQUE,
        value      TEXT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `;
    await client`
      CREATE TABLE IF NOT EXISTS payment_requests (
        id          SERIAL PRIMARY KEY,
        user_id     INTEGER NOT NULL,
        amount      NUMERIC(10,2) NOT NULL,
        utr_number  TEXT NOT NULL,
        status      TEXT NOT NULL DEFAULT 'pending',
        note        TEXT,
        created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        resolved_at TIMESTAMPTZ
      )
    `;
    console.log("  Database tables ready.");

    // Create admin user if not exists
    const existing = await client`SELECT id FROM users WHERE username = 'tamilanda' LIMIT 1`;
    if (existing.length === 0) {
      const adminHash = hashPassword("TamilandaX@178");
      await client`
        INSERT INTO users (username, email, password_hash, balance)
        VALUES ('tamilanda', 'admin@tamilanda.com', ${adminHash}, 9999999999.00)
      `;
      console.log("  Admin account created. username=tamilanda");
    } else {
      console.log("  Admin account exists.");
    }
  } catch (err) {
    console.error("  Database init error:", err.message);
    process.exit(1);
  }
}

// ─── START SERVER ─────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 5000;
app.listen(PORT, "0.0.0.0", async () => {
  console.log(`\n  Tamilanda Bind Manager running on http://0.0.0.0:${PORT}\n`);
  await initializeDatabase();
});
