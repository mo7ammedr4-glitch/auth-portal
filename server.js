const express = require("express");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { getPool, ready } = require("./db");

const MIN_PASS = 8;
/* ====== سر توقيع الجلسات ======
   لو JWT_SECRET متحدد على Vercel فهو المستخدم. لو مش متحدد، السر بيتشتق من رابط
   قاعدة البيانات (اللي هو أصلاً سر) بدل ما يتولّد عشوائي كل تشغيل. الفرق مهم:
   السر العشوائي بيتغير مع كل نسخة جديدة من الدالة على Vercel، فكل التوكنات القديمة
   بترجع 401 «غير مصرح» بعد أي نشر أو cold start — وده اللي كان بيوقّف المزامنة. */
const DB_URL_KEYS = [
  "DATABASE_URL", "POSTGRES_URL", "POSTGRES_PRISMA_URL", "NEON_DATABASE_URL",
  "DATABASE_URL_UNPOOLED", "POSTGRES_URL_NON_POOLING", "PG_URL", "PGDATABASE_URL"
];
function resolveJwtSecret() {
  if (process.env.JWT_SECRET) return process.env.JWT_SECRET;
  /* الترتيب ثابت ومكتوب، مش ترتيب مفاتيح البيئة: لو Vercel بيحقن أكتر من رابط
     قاعدة بيانات، لازم كل النسخ تختار نفس الرابط وإلا السر يختلف بينها. */
  const named = DB_URL_KEYS.map((k) => process.env[k]).find((v) => typeof v === "string" && /^postgres(ql)?:\/\//.test(v));
  const dbUrl = named || Object.keys(process.env).sort()
    .map((k) => process.env[k])
    .find((v) => typeof v === "string" && /^postgres(ql)?:\/\//.test(v));
  if (dbUrl) {
    console.warn("[auth] JWT_SECRET مش متحدد — السر مشتق من رابط قاعدة البيانات. الأفضل تحدد JWT_SECRET على Vercel.");
    return crypto.createHash("sha256").update("checkup3-jwt|" + dbUrl).digest("hex");
  }
  console.warn("[auth] JWT_SECRET مش متحدد — السر هيتغير مع كل تشغيل والجلسات هتبوظ.");
  return crypto.randomBytes(48).toString("hex");
}
const JWT_SECRET = resolveJwtSecret();

/* ====== كود تحقق على البريد قبل تغيير كلمة السر ======
   الكود بيتولد على السيرفر، مربوط بحساب واحد وطلب واحد، ومخزّن كـhash بس.
   كلمة السر الجديدة بتتخزن مشفرة ومش بتتطبق غير لما الكود يرجع صح، فطلب
   اتقطع في النص مبيغيّرش حاجة. */
const CODE_TTL_MS = 10 * 60 * 1000;
const CODE_RESEND_MS = 60 * 1000;
const CODE_MAX_SENDS = 3;
const CODE_MAX_ATTEMPTS = 5;
const RESEND_ENDPOINT = "https://api.resend.com/emails";
const BREVO_ENDPOINT = "https://api.brevo.com/v3/smtp/email";
/* مزوّد الإرسال: Resend لو RESEND_API_KEY موجود، وإلا Brevo لو BREVO_API_KEY موجود.
   عنوان المرسل ملوش مكان في الكود: في Resend الافتراضي onboarding@resend.dev،
   وفي Brevo بيجي من BREVO_FROM. */
const mailProvider = () => {
  if (String(process.env.RESEND_API_KEY || "").trim()) return "resend";
  if (String(process.env.BREVO_API_KEY || "").trim()) return "brevo";
  return "";
};
const resendFrom = () => String(process.env.RESEND_FROM || "").trim() || "CheckUp3 <onboarding@resend.dev>";
const mailFrom = () => String(process.env.BREVO_FROM || "").trim();
const mailFromName = () => String(process.env.BREVO_FROM_NAME || "CheckUp3").trim() || "CheckUp3";

const app = express();
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  next();
});
/* التطبيق بيحمّل صفحته من سيرفر محلي على 127.0.0.1، فنداء الـAPI من الصفحة
   بيبقى cross-origin. الـCORS ده بيسمح للمتصفح (Chromium) إنه ينفّذ النداء بنفسه
   لما مسار البريدج يتأخر — والشبكة بتاعة Chromium بتجرب IPv4 وIPv6 مع بعض، فمش
   بتعلّق لو IPv6 مش متاح. التوكن بيتحط في الهيدر مش في كوكي، فمفيش كوكيز بتتبعت
   مع ACAO *، واللي مش معاه توكن سليم بياخد 401 زي أي حد تاني. */
const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Max-Age": "600"
};
app.use((req, res, next) => {
  for (const k of Object.keys(CORS_HEADERS)) res.setHeader(k, CORS_HEADERS[k]);
  if (req.method === "OPTIONS") return res.status(204).end();
  next();
});

app.use(express.json({ limit: "8mb" })); /* كشوف فيها صور بتتبعت كـJSON، فالسقف اتوسّع */

/* حارس أخير: أي طلب لازم ياخد رد خلال 25 ثانية، حتى لو حاجة في المسار علّقت.
   العمليات نفسها ليها مهل أقصر، وده بس عشان ما يفضلش طلب معلّق من غير رد. */
app.use((req, res, next) => {
  const timer = setTimeout(() => {
    if (res.headersSent) return;
    try { fail(res, 504, "الطلب اتأخر. حاول تاني."); } catch (e) { /* الاتصال اتقفل */ }
  }, 25000);
  const clear = () => clearTimeout(timer);
  res.on("finish", clear);
  res.on("close", clear);
  next();
});

/* ====== صلاحيات المدير ======
   الإيميلات اللي هنا بتتحسب مدير دايماً، مهما كان الدور المخزّن في قاعدة البيانات،
   فمش محتاج تشغّل SQL عشان تبقى مدير: سجّل دخول وخلاص. OWNER_EMAILS على Vercel
   بيضيف إيميلات تانية (مفصولة بفاصلة). */
const OWNER_EMAILS = String(process.env.OWNER_EMAILS || "mo7ammed.2628@gmail.com")
  .split(",")
  .map((e) => e.trim().toLowerCase())
  .filter(Boolean);
const isOwnerEmail = (email) => OWNER_EMAILS.indexOf(String(email || "").trim().toLowerCase()) !== -1;

const norm = (e) => String(e || "").trim().toLowerCase();
const validEmail = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);

function makeLimiter({ windowMs, max, keyFn }) {
  const hits = new Map();
  return (req, res, next) => {
    const key = keyFn ? keyFn(req) : req.ip;
    const now = Date.now();
    let rec = hits.get(key);
    if (!rec || now - rec.start > windowMs) { rec = { start: now, count: 0 }; hits.set(key, rec); }
    rec.count++;
    if (rec.count > max) return res.status(429).json({ error: "محاولات كثيرة. حاول تاني بعد شوية." });
    next();
  };
}

function fail(res, code, msg) { return res.status(code).json({ error: msg }); }

function getUser(req) {
  const h = req.headers.authorization || "";
  const t = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!t) return null;
  try { return jwt.verify(t, JWT_SECRET); } catch { return null; }
}

const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

function sameHash(a, b) {
  const x = Buffer.from(String(a || ""), "utf8");
  const y = Buffer.from(String(b || ""), "utf8");
  if (x.length !== y.length) return false;
  return crypto.timingSafeEqual(x, y);
}

/* The table is created on first use so the deploy needs no separate migration step.
   CREATE ... IF NOT EXISTS is safe to run on every cold start. */
let codeTableReady = null;
function ensureCodeTable(db) {
  if (!codeTableReady) {
    codeTableReady = (async () => {
      await db.query(`CREATE TABLE IF NOT EXISTS pwd_change_codes (
        id text PRIMARY KEY,
        user_id text NOT NULL,
        email text NOT NULL,
        code_hash text NOT NULL,
        pass_hash text NOT NULL,
        expires_at bigint NOT NULL,
        attempts integer NOT NULL DEFAULT 0,
        sends integer NOT NULL DEFAULT 1,
        last_sent_at bigint NOT NULL,
        consumed boolean NOT NULL DEFAULT false,
        created_at bigint NOT NULL
      )`);
      await db.query("CREATE INDEX IF NOT EXISTS pwd_change_codes_user_idx ON pwd_change_codes (user_id)");
    })().catch((err) => { codeTableReady = null; throw err; });
  }
  return codeTableReady;
}

/* ====== كشوف الحساب على السيرفر ======
   كل كشف بيتخزن كـJSON نصي مربوط بصاحب الحساب، فلو التطبيق اتشال أو الموبايل
   اتغير، الكشوف بترجع له تاني. السقف 6 ميجا للكشف الواحد. */
const REPORT_MAX_BYTES = 6 * 1024 * 1024;
const REPORT_MAX_ID = 80;

/* ====== حماية من التعليق ======
   الترحيل (CREATE/ALTER) بياخد أقفال على جدول reports. لو فيه اتصال قديم لسه
   ماسك قفل، الجملة بتستنى للأبد والطلب بيعلّق من غير أي رد — ده اللي كان بيخلي
   listReports يفضل 120 ثانية. فبقى: مهلة قفل ومهلة جملة على نفس الاتصال، سقف
   زمني بالجافاسكريبت على الترحيل كله، والترحيل عمره ما بيرمي خطأ للطلب. */
const MIGRATION_DEADLINE_MS = 20000;
const DB_LOCK_TIMEOUT = "3s";
const DB_STATEMENT_TIMEOUT = "15s";
const DB_OP_TIMEOUT_MS = 15000;
/* بعد تعليق، الطلبات الجديدة بترجع بسرعة بدل ما تتراكم على نفس القفل */
let reportsBusyUntil = 0;

function withTimeout(promise, ms, label) {
  let timer = null;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error("db_timeout:" + (label || "op"));
      err.code = "DB_TIMEOUT";
      reject(err);
    }, ms);
  });
  return Promise.race([promise, deadline]).finally(() => { if (timer) clearTimeout(timer); });
}

function isMissingTable(err) {
  const code = err && (err.code || err.errno);
  const msg = String((err && err.message) || err || "");
  return code === "42P01" || /relation .*does not exist|no such table|table .*not found/i.test(msg);
}

function isMissingColumn(err) {
  const code = err && (err.code || err.errno);
  const msg = String((err && err.message) || err || "");
  return code === "42703" || /column .*does not exist|no such column/i.test(msg);
}

let reportsTableReady = null;
/* أعمدة صاحب الكشف بتتقرأ من information_schema مرة واحدة، فالاستعلام بيتبني على
   الجدول اللي موجود فعلاً بدل ما يعتمد على الترحيل إنه نجح. */
let reportsCreatorCols = null;
async function reportsHasCreatorCols(db) {
  if (reportsCreatorCols !== null) return reportsCreatorCols;
  try {
    const r = await withTimeout(db.query("SELECT column_name FROM information_schema.columns WHERE table_name = 'reports'"), 5000, "reports-cols");
    const names = (r.rows || []).map((x) => String(x.column_name || ""));
    if (!names.length) return null;
    reportsCreatorCols = names.indexOf("created_by") !== -1 && names.indexOf("created_by_name") !== -1;
  } catch (e) { return null; }
  return reportsCreatorCols;
}

async function runReportsMigration(db) {
  /* اتصال واحد مخصص: SET LOCAL بيسري على نفس الاتصال وبيرجع لوحده بعد الـCOMMIT */
  let client = null;
  try {
    if (typeof db.connect === "function") client = await db.connect();
  } catch (e) { client = null; }
  const q = (sql) => (client ? client.query(sql) : db.query(sql));
  let inTx = false;
  try {
    if (client) {
      await q("BEGIN");
      inTx = true;
      await q("SET LOCAL lock_timeout = '" + DB_LOCK_TIMEOUT + "'");
      await q("SET LOCAL statement_timeout = '" + DB_STATEMENT_TIMEOUT + "'");
    }
    await q(`CREATE TABLE IF NOT EXISTS reports (
        user_id text NOT NULL,
        id text NOT NULL,
        title text NOT NULL DEFAULT '',
        payload text NOT NULL,
        bytes bigint NOT NULL DEFAULT 0,
        created_by text NOT NULL DEFAULT '',
        created_by_name text NOT NULL DEFAULT '',
        created_at bigint NOT NULL,
        updated_at bigint NOT NULL,
        PRIMARY KEY (user_id, id)
      )`);
    await q("CREATE INDEX IF NOT EXISTS reports_user_idx ON reports (user_id)");
    /* الجدول موجود في الإنتاج من غير عمودين صاحب الكشف، فبيتضافوا هنا مرة واحدة */
    for (const stmt of [
      "ALTER TABLE reports ADD COLUMN IF NOT EXISTS created_by text NOT NULL DEFAULT ''",
      "ALTER TABLE reports ADD COLUMN IF NOT EXISTS created_by_name text NOT NULL DEFAULT ''"
    ]) {
      try { await q(stmt); } catch (e) { /* قاعدة قديمة أو قفل: بنكمل عادي */ }
    }
    if (inTx) await q("COMMIT");
    inTx = false;
  } catch (e) {
    if (inTx) { try { await q("ROLLBACK"); } catch (e2) {} }
    throw e;
  } finally {
    if (client && typeof client.release === "function") { try { client.release(); } catch (e) {} }
  }
}

function ensureReportsTable(db) {
  if (reportsTableReady) return reportsTableReady;
  reportsTableReady = withTimeout(runReportsMigration(db), MIGRATION_DEADLINE_MS, "reports-migration")
    .then(() => { reportsCreatorCols = null; return true; })
    .catch((err) => {
      console.error("[db] reports migration:", (err && err.message) || err);
      reportsTableReady = null; /* محاولة تانية في الطلب الجاي */
      return false;
    });
  return reportsTableReady;
}

/* النداء بيمر من هنا: لو الترحيل اتأخر أو الجدول مقفول، الطلب بيرجع رد حقيقي
   بدل ما يعلّق. والقراءة بتتحمل جدول قديم من غير أعمدة صاحب الكشف. */
async function reportDb(db, run, fallback) {
  if (Date.now() < reportsBusyUntil) {
    const err = new Error("db_busy");
    err.code = "DB_TIMEOUT";
    throw err;
  }
  await ensureReportsTable(db);
  try {
    return await withTimeout(run(), DB_OP_TIMEOUT_MS, "reports-op");
  } catch (err) {
    if (err && err.code === "DB_TIMEOUT") {
      reportsBusyUntil = Date.now() + 30000;
      throw err;
    }
    if (fallback && isMissingColumn(err)) {
      return await withTimeout(fallback(), DB_OP_TIMEOUT_MS, "reports-op-fallback");
    }
    throw err;
  }
}

function codeEmailHtml(code, minutes) {
  return `<!doctype html><html dir="rtl" lang="ar"><body style="margin:0;padding:24px;background:#0b1220;font-family:Tahoma,Arial,sans-serif;color:#e5e7eb">
  <div style="max-width:480px;margin:0 auto;background:#111c2e;border:1px solid #22304a;border-radius:16px;padding:24px">
    <h2 style="margin:0 0 8px;font-size:18px;color:#ffffff">كود تغيير كلمة السر</h2>
    <p style="margin:0 0 16px;font-size:13px;line-height:1.9;color:#9fb0c8">وصلنا طلب لتغيير كلمة السر على حسابك في CheckUp3. اكتب الكود ده في التطبيق عشان التغيير يتم:</p>
    <div style="font-family:monospace;font-size:34px;letter-spacing:10px;text-align:center;background:#0b1220;border:1px solid #22304a;border-radius:12px;padding:16px 8px;color:#34d399;font-weight:bold">${code}</div>
    <p style="margin:16px 0 0;font-size:12px;line-height:1.9;color:#9fb0c8">الكود صالح ${minutes} دقايق وبس، وبيتستخدم مرة واحدة.</p>
    <p style="margin:8px 0 0;font-size:12px;line-height:1.9;color:#fbbf24">لو مش انت اللي طلبت ده، متكتبش الكود وكلّم مدير المركز. كلمة السر مش هتتغير.</p>
  </div></body></html>`;
}

function codeEmailText(code, minutes) {
  return "كود تغيير كلمة السر في CheckUp3: " + code + "\n" +
    "الكود صالح " + minutes + " دقايق وبس، وبيتستخدم مرة واحدة.\n" +
    "لو مش انت اللي طلبت ده، متكتبش الكود وكلّم مدير المركز.";
}

/* Throws an Error with .code = "mail_not_configured" when the key or the sender is
   missing, and "mail_failed" when Brevo refuses, so the route can answer in Arabic. */
async function sendCodeEmail(to, code) {
  const provider = mailProvider();
  if (!provider) {
    const err = new Error("no mail provider configured");
    err.code = "mail_not_configured";
    err.missing = "RESEND_API_KEY";
    throw err;
  }
  if (typeof fetch !== "function") {
    const err = new Error("fetch is not available on this runtime");
    err.code = "mail_failed";
    throw err;
  }
  const minutes = Math.round(CODE_TTL_MS / 60000);
  const subject = "كود تغيير كلمة السر — CheckUp3";
  const html = codeEmailHtml(code, minutes);
  const text = codeEmailText(code, minutes);

  let url;
  let headers;
  let body;
  if (provider === "resend") {
    const key = String(process.env.RESEND_API_KEY || "").trim();
    url = RESEND_ENDPOINT;
    headers = { Authorization: "Bearer " + key, "Content-Type": "application/json" };
    body = { from: resendFrom(), to: [to], subject, html, text };
  } else {
    const key = String(process.env.BREVO_API_KEY || "").trim();
    const from = mailFrom();
    if (!from) {
      const err = new Error("BREVO_FROM is not set");
      err.code = "mail_not_configured";
      err.missing = "BREVO_FROM";
      throw err;
    }
    url = BREVO_ENDPOINT;
    headers = { "api-key": key, "Content-Type": "application/json", accept: "application/json" };
    body = { sender: { email: from, name: mailFromName() }, to: [{ email: to }], subject, htmlContent: html, textContent: text };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  let response;
  try {
    response = await fetch(url, { method: "POST", headers, body: JSON.stringify(body), signal: controller.signal });
  } catch (e) {
    console.error("[auth] " + provider + " request failed", e && e.message);
    const err = new Error(provider + " request failed: " + (e && e.message));
    err.code = "mail_failed";
    throw err;
  } finally {
    clearTimeout(timer);
  }
  if (!response.ok) {
    let detail = "";
    try { detail = String(await response.text()).slice(0, 300); } catch (e) { detail = ""; }
    /* the provider's own status and body, so a rejection is diagnosable from the logs */
    console.error("[auth] " + provider + " refused the send", "status=" + response.status, "to=" + to, "body=" + detail);
    const err = new Error(provider + " " + response.status);
    err.code = "mail_failed";
    err.status = response.status;
    throw err;
  }
  console.log("[auth] code email sent via " + provider + " to " + to + " (status " + response.status + ")");
}

function mailConfigMessage(err) {
  const name = (err && err.missing) || "BREVO_API_KEY";
  return "إرسال الكود مش متظبط على السيرفر: " + name + " ناقص. كلّم مدير المركز.";
}

const OPS = {
  async register(req, res, p) {
    const name = String(p.name || "").trim().slice(0, 80);
    const email = norm(p.email);
    const password = String(p.password || "");
    if (!name || !validEmail(email) || password.length < MIN_PASS)
      return fail(res, 400, "بيانات غير مكتملة أو كلمة المرور أقل من " + MIN_PASS + " أحرف");

    const db = getPool();
    const exists = await db.query("SELECT 1 FROM users WHERE email = $1", [email]);
    if (exists.rowCount) return fail(res, 409, "البريد الإلكتروني مسجل مسبقاً");
    try {
      await db.query(
        "INSERT INTO users (id,name,email,role,active,pass_hash) VALUES ($1,$2,$3,'user',true,$4)",
        [crypto.randomUUID(), name, email, bcrypt.hashSync(password, 12)]
      );
    } catch (err) {
      if (err && err.code === "23505") return fail(res, 409, "البريد الإلكتروني مسجل مسبقاً");
      throw err;
    }
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'REGISTER_OK')", [email]);
    res.status(201).json({ message: "تم إنشاء الحساب بنجاح" });
  },

  async login(req, res, p) {
    const email = norm(p.email);
    const password = String(p.password || "");
    const db = getPool();
    const { rows } = await db.query("SELECT * FROM users WHERE email = $1", [email]);
    const u = rows[0];
    if (!u || !bcrypt.compareSync(password, u.pass_hash)) {
      await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'LOGIN_FAIL')", [email]);
      return fail(res, 401, "البريد الإلكتروني أو كلمة المرور غير صحيحة");
    }
    if (!u.active) {
      await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'LOGIN_BLOCKED')", [email]);
      return fail(res, 403, "الحساب موقوف");
    }
    await db.query("UPDATE users SET last_login = now() WHERE id = $1", [u.id]);
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'LOGIN_OK')", [email]);
    /* صاحب المركز بيبقى مدير تلقائياً من غير أي SQL */
    let role = u.role;
    if (isOwnerEmail(u.email) && role !== "admin") {
      await db.query("UPDATE users SET role = 'admin' WHERE id = $1", [u.id]);
      role = "admin";
    }
    const token = jwt.sign({ id: u.id, email: u.email, role, name: u.name }, JWT_SECRET, { expiresIn: "7d" });
    res.json({ token, user: { id: u.id, name: u.name, email: u.email, role } });
  },

  async forgot(req, res, p) {
    /* نفس مسار تغيير كلمة السر: الكود بيتولد على السيرفر وبيتبعت على بريد الحساب.
       لو البريد مش مسجل، الرد بيفضل عام ومفيش إرسال. */
    const email = norm(p.email);
    const generic = { message: "لو الحساب موجود، هيوصلك كود على البريد المسجل عليه. بص في الـSpam كمان." };
    if (!validEmail(email)) return res.json(generic);
    const db = getPool();
    const { rowCount } = await db.query("SELECT 1 FROM users WHERE email = $1", [email]);
    if (!rowCount) return res.json(generic);

    const code = String(crypto.randomInt(100000, 1000000));
    await db.query("DELETE FROM otps WHERE email = $1", [email]);
    await db.query("INSERT INTO otps (email,code,expires_at,attempts) VALUES ($1,$2,$3,0)", [email, code, Date.now() + 10 * 60 * 1000]);

    try {
      await sendCodeEmail(email, code);
    } catch (err) {
      await db.query("DELETE FROM otps WHERE email = $1", [email]);
      if (err && err.code === "mail_not_configured") return fail(res, 503, mailConfigMessage(err));
      return fail(res, 502, "مقدرناش نبعت الكود على البريد ده. جرّب تاني بعد شوية.");
    }

    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'PASSWORD_RESET_CODE_SENT')", [email]);
    res.json({ message: "بعتنالك كود على " + email + ". بص في الـSpam كمان." });
  },

  async reset(req, res, p) {
    const email = norm(p.email);
    const code = String(p.code || "").trim();
    const newPassword = String(p.newPassword || "");
    if (newPassword.length < MIN_PASS) return fail(res, 400, "كلمة المرور يجب أن تكون " + MIN_PASS + " أحرف على الأقل");
    const db = getPool();
    const { rows } = await db.query("SELECT * FROM otps WHERE email = $1", [email]);
    const otp = rows[0];
    if (!otp || Date.now() > Number(otp.expires_at)) return fail(res, 400, "رمز التحقق غير صحيح أو منتهي");
    if (otp.attempts >= 5) {
      await db.query("DELETE FROM otps WHERE email = $1", [email]);
      return fail(res, 400, "محاولات كثيرة على الرمز. اطلب رمز جديد.");
    }
    if (otp.code !== code) {
      await db.query("UPDATE otps SET attempts = attempts + 1 WHERE email = $1", [email]);
      return fail(res, 400, "رمز التحقق غير صحيح أو منتهي");
    }
    const upd = await db.query("UPDATE users SET pass_hash = $1 WHERE email = $2", [bcrypt.hashSync(newPassword, 12), email]);
    await db.query("DELETE FROM otps WHERE email = $1", [email]);
    if (!upd.rowCount) return fail(res, 400, "رمز التحقق غير صحيح أو منتهي");
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'PASSWORD_RESET_OK')", [email]);
    res.json({ message: "تم تحديث كلمة المرور بنجاح" });
  },

  async changePassword(req, res) {
    /* The old one-step op is gone: a client that still calls it would change a password
       with no email check, so it is refused instead of silently bypassing the code. */
    return fail(res, 426, "حدّث التطبيق لآخر نسخة عشان تقدر تغيّر كلمة السر بالتحقق من البريد.");
  },

  /* Step 1: the signed-in account proves the current password, says where the code goes,
     and gets back a request id. Nothing about the password changes yet. */
  async passwordChangeStart(req, res, p, id, user) {
    const currentPassword = String(p.currentPassword || "");
    const newPassword = String(p.newPassword || "");
    const email = norm(p.email);
    if (!currentPassword) return fail(res, 400, "اكتب كلمة المرور الحالية");
    if (newPassword.length < MIN_PASS) return fail(res, 400, "كلمة المرور الجديدة لازم تكون " + MIN_PASS + " أحرف على الأقل");
    if (currentPassword === newPassword) return fail(res, 400, "كلمة المرور الجديدة لازم تختلف عن الحالية");
    if (!validEmail(email)) return fail(res, 400, "اكتب بريد إلكتروني صحيح عشان يوصلك الكود");

    const db = getPool();
    const { rows } = await db.query("SELECT id,email,active,pass_hash FROM users WHERE id = $1", [user.id]);
    const u = rows[0];
    if (!u) return fail(res, 404, "المستخدم غير موجود");
    if (!u.active) return fail(res, 403, "الحساب موقوف");
    if (!bcrypt.compareSync(currentPassword, u.pass_hash)) {
      await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'PASSWORD_CHANGE_FAIL')", [u.email]);
      return fail(res, 400, "كلمة المرور الحالية غير صحيحة");
    }

    await ensureCodeTable(db);
    /* One live request per account: a new start drops whatever was pending before. */
    await db.query("DELETE FROM pwd_change_codes WHERE user_id = $1", [u.id]);

    const requestId = crypto.randomUUID();
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
    const now = Date.now();
    await db.query(
      "INSERT INTO pwd_change_codes (id,user_id,email,code_hash,pass_hash,expires_at,attempts,sends,last_sent_at,consumed,created_at) VALUES ($1,$2,$3,$4,$5,$6,0,1,$7,false,$7)",
      [requestId, u.id, email, sha256(requestId + ":" + code), bcrypt.hashSync(newPassword, 12), now + CODE_TTL_MS, now]
    );

    try {
      await sendCodeEmail(email, code);
    } catch (err) {
      await db.query("DELETE FROM pwd_change_codes WHERE id = $1", [requestId]);
      if (err && err.code === "mail_not_configured")
        return fail(res, 503, mailConfigMessage(err));
      return fail(res, 502, "مقدرناش نبعت الكود على البريد ده. اتأكد من العنوان وجرّب تاني.");
    }

    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'PASSWORD_CHANGE_CODE_SENT')", [email]);
    res.json({
      requestId,
      email,
      expiresInSeconds: Math.round(CODE_TTL_MS / 1000),
      resendAfterSeconds: Math.round(CODE_RESEND_MS / 1000),
      message: "بعتنالك كود تحقق على " + email
    });
  },

  /* Step 2: the code comes back. Only a correct, unexpired, unused code applies the
     password hash that step 1 stored. */
  async passwordChangeVerify(req, res, p, id, user) {
    const requestId = String(p.requestId || "").trim();
    const code = String(p.code || "").replace(/\D/g, "");
    if (!requestId) return fail(res, 400, "الطلب غير معروف. ابدأ تغيير كلمة السر من الأول");
    if (code.length !== 6) return fail(res, 400, "الكود 6 أرقام");

    const db = getPool();
    await ensureCodeTable(db);
    const { rows } = await db.query("SELECT * FROM pwd_change_codes WHERE id = $1 AND user_id = $2", [requestId, user.id]);
    const rec = rows[0];
    if (!rec || rec.consumed) return fail(res, 400, "الطلب ده خلص. ابدأ تغيير كلمة السر من الأول");
    if (Date.now() > Number(rec.expires_at)) {
      await db.query("DELETE FROM pwd_change_codes WHERE id = $1", [requestId]);
      return fail(res, 400, "الكود انتهت صلاحيته. اطلب كود جديد");
    }
    if (Number(rec.attempts) >= CODE_MAX_ATTEMPTS) {
      await db.query("DELETE FROM pwd_change_codes WHERE id = $1", [requestId]);
      return fail(res, 400, "محاولات كتير على الكود ده. ابدأ من الأول");
    }
    if (!sameHash(sha256(requestId + ":" + code), rec.code_hash)) {
      await db.query("UPDATE pwd_change_codes SET attempts = attempts + 1 WHERE id = $1", [requestId]);
      return fail(res, 400, "الكود غلط. اتأكد منه وجرّب تاني");
    }

    /* Single use: the row is claimed in one statement, so two requests racing on the
       same code cannot both apply a password. */
    const claim = await db.query(
      "UPDATE pwd_change_codes SET consumed = true WHERE id = $1 AND consumed = false RETURNING pass_hash",
      [requestId]
    );
    if (!claim.rows[0]) return fail(res, 400, "الكود ده اتستخدم قبل كده. ابدأ من الأول");

    const upd = await db.query("UPDATE users SET pass_hash = $1 WHERE id = $2 RETURNING email", [claim.rows[0].pass_hash, user.id]);
    await db.query("DELETE FROM pwd_change_codes WHERE id = $1", [requestId]);
    if (!upd.rows[0]) return fail(res, 404, "المستخدم غير موجود");
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'PASSWORD_CHANGE_OK')", [upd.rows[0].email]);
    res.json({ message: "تم تحديث كلمة السر بعد التحقق من البريد" });
  },

  /* A new code for the same request, to the same address. Capped by a cooldown and a
     send count so the endpoint cannot be used as an email cannon. */
  async passwordChangeResend(req, res, p, id, user) {
    const requestId = String(p.requestId || "").trim();
    if (!requestId) return fail(res, 400, "الطلب غير معروف. ابدأ تغيير كلمة السر من الأول");

    const db = getPool();
    await ensureCodeTable(db);
    const { rows } = await db.query("SELECT * FROM pwd_change_codes WHERE id = $1 AND user_id = $2", [requestId, user.id]);
    const rec = rows[0];
    if (!rec || rec.consumed) return fail(res, 400, "الطلب ده خلص. ابدأ تغيير كلمة السر من الأول");
    if (Date.now() > Number(rec.expires_at)) {
      await db.query("DELETE FROM pwd_change_codes WHERE id = $1", [requestId]);
      return fail(res, 400, "الكود انتهت صلاحيته. ابدأ من الأول");
    }
    if (Number(rec.sends) >= CODE_MAX_SENDS) return fail(res, 429, "بعتنالك الكود " + CODE_MAX_SENDS + " مرات. ابدأ تغيير كلمة السر من الأول");
    const waitMs = CODE_RESEND_MS - (Date.now() - Number(rec.last_sent_at));
    if (waitMs > 0) return fail(res, 429, "استنى " + Math.ceil(waitMs / 1000) + " ثانية قبل ما تطلب كود جديد");

    const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
    const now = Date.now();
    try {
      await sendCodeEmail(rec.email, code);
    } catch (err) {
      if (err && err.code === "mail_not_configured")
        return fail(res, 503, mailConfigMessage(err));
      return fail(res, 502, "مقدرناش نبعت الكود. جرّب تاني بعد شوية");
    }
    await db.query(
      "UPDATE pwd_change_codes SET code_hash = $1, sends = sends + 1, last_sent_at = $2, attempts = 0, expires_at = $3 WHERE id = $4",
      [sha256(requestId + ":" + code), now, now + CODE_TTL_MS, requestId]
    );
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'PASSWORD_CHANGE_CODE_SENT')", [rec.email]);
    res.json({
      requestId,
      email: rec.email,
      expiresInSeconds: Math.round(CODE_TTL_MS / 1000),
      resendAfterSeconds: Math.round(CODE_RESEND_MS / 1000),
      message: "بعتنا كود جديد على " + rec.email
    });
  },

  /* ---- كشوف الحساب ----
     الفاحص بيقرأ كشوفه هو بس، والمدير بيقرأ كل الكشوف. التعديل والحذف للمدير فقط:
     الفاحص يقدر ينشئ كشف جديد، لكن كشف محفوظ ميتعدلش غير من المدير. */
  async saveReport(req, res, p, id, user) {
    const isAdminUser = user.role === "admin";
    const reportId = String(p.id || "").trim();
    if (!reportId || reportId.length > REPORT_MAX_ID) return fail(res, 400, "رقم الكشف غير صالح");
    const payload = p.payload;
    if (!payload || typeof payload !== "object") return fail(res, 400, "بيانات الكشف غير صالحة");
    let body;
    try { body = JSON.stringify(payload); } catch (e) { return fail(res, 400, "بيانات الكشف غير قابلة للحفظ"); }
    if (Buffer.byteLength(body, "utf8") > REPORT_MAX_BYTES) return fail(res, 413, "الكشف أكبر من الحد المسموح (6 ميجا)");

    const db = getPool();
    await ensureReportsTable(db);
    const ownerId = String(p.ownerId || "").trim();
    const targetOwner = (isAdminUser && ownerId) ? ownerId : user.id;
    const existing = await db.query("SELECT user_id, created_by, created_by_name FROM reports WHERE id = $1", [reportId]);
    const row = (existing.rows || []).find((r) => String(r.user_id) === String(targetOwner));
    if (row && !isAdminUser) return fail(res, 403, "تعديل كشف محفوظ للمدير فقط");

    const title = String(p.title || "").trim().slice(0, 200);
    const createdBy = row ? String(row.created_by || "") : String(payload.createdBy || user.email || "");
    const createdByName = row ? String(row.created_by_name || "") : String(payload.createdByName || user.name || "");
    const now = Date.now();
    const bytes = Buffer.byteLength(body, "utf8");
    try {
      await db.query(
        `INSERT INTO reports (user_id,id,title,payload,bytes,created_by,created_by_name,created_at,updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8)
         ON CONFLICT (user_id,id) DO UPDATE SET payload = $4, title = $3, bytes = $5, updated_at = $8`,
        [targetOwner, reportId, title, body, bytes, createdBy, createdByName, now]
      );
    } catch (e) {
      if (!isMissingColumn(e)) throw e;
      /* جدول قديم من غير أعمدة صاحب الكشف: بنحفظ الكشف نفسه */
      await db.query(
        `INSERT INTO reports (user_id,id,title,payload,bytes,created_at,updated_at) VALUES ($1,$2,$3,$4,$5,$6,$6)
         ON CONFLICT (user_id,id) DO UPDATE SET payload = $4, title = $3, bytes = $5, updated_at = $6`,
        [targetOwner, reportId, title, body, bytes, now]
      );
    }
    res.json({ id: reportId, ownerId: targetOwner, updatedAt: now });
  },

  async listReports(req, res, p, id, user) {
    const db = getPool();
    await ensureReportsTable(db);
    const isAdminUser = user.role === "admin";
    const withCreator = !!(await reportsHasCreatorCols(db));
    /* الأعمدة بتتقرأ من الجدول الحقيقي، والربط بيتحول لـtext عشان فرق النوع بين
       users.id و reports.user_id ما يوقّفش الاستعلام بـoperator does not exist */
    const creator = withCreator ? ", r.created_by, r.created_by_name" : "";
    const adminSql = "SELECT r.id, r.title, r.user_id" + creator + ", r.created_at, r.updated_at, r.bytes, u.email AS owner_email, u.name AS owner_name FROM reports r LEFT JOIN users u ON u.id::text = r.user_id::text ORDER BY r.updated_at DESC";
    const ownSql = "SELECT r.id, r.title, r.user_id" + creator + ", r.created_at, r.updated_at, r.bytes FROM reports r WHERE r.user_id = $1 ORDER BY r.updated_at DESC";
    const plainAdmin = "SELECT r.id, r.title, r.user_id, r.created_at, r.updated_at, r.bytes, u.email AS owner_email, u.name AS owner_name FROM reports r LEFT JOIN users u ON u.id::text = r.user_id::text ORDER BY r.updated_at DESC";
    const plainOwn = "SELECT r.id, r.title, r.user_id, r.created_at, r.updated_at, r.bytes FROM reports r WHERE r.user_id = $1 ORDER BY r.updated_at DESC";
    const params = isAdminUser ? [] : [user.id];
    const { rows } = await reportDb(
      db,
      () => db.query(isAdminUser ? adminSql : ownSql, params),
      () => db.query(isAdminUser ? plainAdmin : plainOwn, params)
    );
    res.json({
      count: rows.length,
      scope: isAdminUser ? "all" : "own",
      reports: rows.map((r) => ({
        id: r.id,
        title: r.title || "",
        ownerId: r.user_id,
        ownerEmail: r.owner_email || "",
        ownerName: r.owner_name || "",
        createdBy: r.created_by || "",
        createdByName: r.created_by_name || "",
        createdAt: Number(r.created_at),
        updatedAt: Number(r.updated_at),
        bytes: Number(r.bytes || 0)
      }))
    });
  },

  async getReport(req, res, p, id, user) {
    const reportId = String(p.id || "").trim();
    if (!reportId) return fail(res, 400, "رقم الكشف مطلوب");
    const db = getPool();
    await ensureReportsTable(db);
    const isAdminUser = user.role === "admin";
    const ownerId = String(p.ownerId || "").trim();
    const withCreator = !!(await reportsHasCreatorCols(db));
    const creator = withCreator ? ",created_by,created_by_name" : "";
    const cols = "SELECT id,title,payload,user_id" + creator + ",created_at,updated_at FROM reports WHERE id = $1";
    const plain = "SELECT id,title,payload,user_id,created_at,updated_at FROM reports WHERE id = $1";
    const { rows } = await reportDb(
      db,
      () => (isAdminUser
        ? db.query(ownerId ? cols + " AND user_id = $2" : cols, ownerId ? [reportId, ownerId] : [reportId])
        : db.query(cols + " AND user_id = $2", [reportId, user.id])),
      () => (isAdminUser
        ? db.query(ownerId ? plain + " AND user_id = $2" : plain, ownerId ? [reportId, ownerId] : [reportId])
        : db.query(plain + " AND user_id = $2", [reportId, user.id]))
    );
    const row = rows[0];
    if (!row) return fail(res, 404, "الكشف غير موجود");
    let payload = null;
    try { payload = JSON.parse(row.payload); } catch (e) { payload = null; }
    if (!payload) return fail(res, 500, "بيانات الكشف تالفة");
    res.json({
      report: {
        id: row.id,
        title: row.title || "",
        payload,
        ownerId: row.user_id,
        createdBy: row.created_by || "",
        createdByName: row.created_by_name || "",
        createdAt: Number(row.created_at),
        updatedAt: Number(row.updated_at)
      }
    });
  },

  async deleteReport(req, res, p, id, user) {
    if (user.role !== "admin") return fail(res, 403, "حذف الكشوف للمدير فقط");
    const reportId = String(p.id || "").trim();
    if (!reportId) return fail(res, 400, "رقم الكشف مطلوب");
    const db = getPool();
    await ensureReportsTable(db);
    const ownerId = String(p.ownerId || "").trim();
    if (ownerId) await db.query("DELETE FROM reports WHERE user_id = $1 AND id = $2", [ownerId, reportId]);
    else await db.query("DELETE FROM reports WHERE id = $1", [reportId]);
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'ADMIN_DELETE_REPORT')", [user.email]);
    res.json({ deleted: true });
  },

  async overview(req, res) {
    const db = getPool();
    await ensureReportsTable(db);
    const users = (await db.query("SELECT id,name,email,role,active,last_login,created_at FROM users ORDER BY created_at")).rows;
    const logs = (await db.query("SELECT ts,email,status FROM login_logs ORDER BY ts DESC LIMIT 50")).rows;
    const counts = (await db.query("SELECT user_id, count(*) AS c FROM reports GROUP BY user_id")).rows;
    const byUser = {};
    counts.forEach((c) => { byUser[String(c.user_id)] = Number(c.c); });
    res.json({
      users: users.map((u) => ({
        id: u.id,
        name: u.name,
        email: u.email,
        role: isOwnerEmail(u.email) ? "admin" : u.role,
        owner: isOwnerEmail(u.email),
        active: u.active,
        lastLogin: u.last_login,
        reportCount: byUser[String(u.id)] || 0
      })),
      logs: logs.map((l) => ({ time: l.ts, email: l.email, status: l.status }))
    });
  },

  async adminReset(req, res, p, id) {
    const np = String(p.newPassword || "");
    if (np.length < MIN_PASS) return fail(res, 400, "كلمة المرور قصيرة (الحد " + MIN_PASS + ")");
    const db = getPool();
    const { rows } = await db.query("UPDATE users SET pass_hash = $1 WHERE id = $2 RETURNING email", [bcrypt.hashSync(np, 12), id]);
    if (!rows[0]) return fail(res, 404, "المستخدم غير موجود");
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,'ADMIN_RESET_PASSWORD')", [rows[0].email]);
    res.json({ message: "تم تعيين كلمة المرور الجديدة" });
  },

  async adminSetRole(req, res, p, id, user) {
    const role = String(p.role || "").trim().toLowerCase();
    if (role !== "admin" && role !== "user") return fail(res, 400, "الصلاحية غير معروفة");
    const db = getPool();
    const { rows } = await db.query("SELECT id,email,role FROM users WHERE id = $1", [id]);
    const u = rows[0];
    if (!u) return fail(res, 404, "المستخدم غير موجود");
    if (isOwnerEmail(u.email)) return fail(res, 400, "حساب صاحب المركز مدير دايماً");
    if (String(u.id) === String(user.id)) return fail(res, 400, "مش ممكن تغيّر صلاحية حسابك انت");
    await db.query("UPDATE users SET role = $1 WHERE id = $2", [role, u.id]);
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,$2)", [u.email, role === "admin" ? "ADMIN_PROMOTE" : "ADMIN_DEMOTE"]);
    res.json({ id: u.id, role });
  },

  async adminToggle(req, res, p, id, user) {
    const db = getPool();
    const { rows } = await db.query("SELECT id,email,role,active FROM users WHERE id = $1", [id]);
    const u = rows[0];
    if (!u) return fail(res, 404, "المستخدم غير موجود");
    if (isOwnerEmail(u.email)) return fail(res, 400, "حساب صاحب المركز مش بيتوقف");
    if (String(u.id) === String(user.id)) return fail(res, 400, "مش ممكن توقف حسابك انت");
    const upd = await db.query("UPDATE users SET active = NOT active WHERE id = $1 RETURNING active", [u.id]);
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,$2)", [u.email, upd.rows[0].active ? "ADMIN_ENABLE" : "ADMIN_DISABLE"]);
    res.json({ active: upd.rows[0].active });
  },

  /* فحص صحة القاعدة من غير توكن: أوقات ونتائج وكود الخطأ بس. مفيش عدّاد ومفيش
     أي بيانات ومفيش نص أي استعلام، عشان العملية دي مفتوحة لأي حد. */
  async diag(req, res) {
    const db = getPool();
    const steps = [];
    const fail = (name, t0, e) => {
      const sqlstate = (e && (e.code || e.errno)) || "";
      const message = String((e && e.message) || e || "").split("\n")[0].slice(0, 160);
      steps.push({ name, ok: false, ms: Date.now() - t0, sqlstate: String(sqlstate), message });
    };
    const runStep = async (name, sql, params) => {
      const t0 = Date.now();
      try {
        await withTimeout(params ? db.query(sql, params) : db.query(sql), 4000, name);
        steps.push({ name, ok: true, ms: Date.now() - t0 });
        return true;
      } catch (e) {
        if (isMissingTable(e)) { steps.push({ name, ok: true, ms: Date.now() - t0, reason: "table-missing" }); return true; }
        fail(name, t0, e);
        return false;
      }
    };

    await runStep("db", "SELECT 1 AS one");
    const reportsOk = await runStep("reportsRead", "SELECT 1 FROM reports LIMIT 1");
    await runStep("usersRead", "SELECT count(*)::int AS n FROM users");

    /* نفس استعلامات الشاشة الحقيقية، بنفس بناء الـSQL بالظبط */
    let creatorCols = false;
    try { creatorCols = !!(await reportsHasCreatorCols(db)); } catch (e) { creatorCols = false; }
    const creator = creatorCols ? ", r.created_by, r.created_by_name" : "";
    const adminSql = "SELECT r.id, r.title, r.user_id" + creator + ", r.created_at, r.updated_at, r.bytes, u.email AS owner_email, u.name AS owner_name FROM reports r LEFT JOIN users u ON u.id::text = r.user_id::text ORDER BY r.updated_at DESC";
    const ownSql = "SELECT r.id, r.title, r.user_id" + creator + ", r.created_at, r.updated_at, r.bytes FROM reports r WHERE r.user_id = $1 ORDER BY r.updated_at DESC";
    if (reportsOk) {
      await runStep("adminList1", adminSql);
      await runStep("adminList2", adminSql);
      await runStep("ownList", ownSql, ["diag-probe-user"]);
    } else {
      /* الجدول نفسه مش بيرد: مش محتاجين نستنى باقي الاستعلامات */
      for (const name of ["adminList1", "adminList2", "ownList"]) steps.push({ name, ok: false, ms: 0, reason: "skipped" });
    }

    /* أقفال reports وusers: عدد الممنوح والمنتظر بس، من غير نص أي استعلام */
    const t4 = Date.now();
    try {
      const r = await withTimeout(db.query("SELECT c.relname AS rel, l.granted AS granted FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname IN ('reports','users')"), 4000, "locks");
      const shape = { reports: { granted: 0, waiting: 0 }, users: { granted: 0, waiting: 0 } };
      for (const row of r.rows || []) {
        const k = String(row.rel || "");
        if (!shape[k]) continue;
        if (row.granted) shape[k].granted += 1;
        else shape[k].waiting += 1;
      }
      steps.push({ name: "locks", ok: true, ms: Date.now() - t4, reports: shape.reports, users: shape.users });
    } catch (e) {
      steps.push({ name: "locks", ok: true, ms: Date.now() - t4, reason: "unavailable" });
    }
    res.json({ ok: steps.every((s) => s.ok), steps });
  }
};

const ADMIN_OPS = new Set(["overview", "adminReset", "adminToggle", "adminSetRole"]);
/* Ops any signed-in account may call: the JWT decides whose password it is. */
const REPORT_OPS = new Set(["saveReport", "listReports", "getReport", "deleteReport"]);
const AUTH_OPS = new Set(["changePassword", "passwordChangeStart", "passwordChangeVerify", "passwordChangeResend", "saveReport", "listReports", "getReport", "deleteReport"]);

const loginLimiter = makeLimiter({ windowMs: 15 * 60e3, max: 10, keyFn: (r) => r.ip + "|" + norm(r.body && r.body.payload && r.body.payload.email) });
const registerLimiter = makeLimiter({ windowMs: 60 * 60e3, max: 10 });
const forgotLimiter = makeLimiter({ windowMs: 15 * 60e3, max: 3, keyFn: (r) => norm(r.body && r.body.payload && r.body.payload.email) || r.ip });
const resetLimiter = makeLimiter({ windowMs: 15 * 60e3, max: 10, keyFn: (r) => norm(r.body && r.body.payload && r.body.payload.email) || r.ip });
const authUserKey = (r) => { const u = getUser(r); return "u|" + (u && u.id ? u.id : r.ip); };
/* Every start sends one email, so it is the tightest of the three. */
const startCodeLimiter = makeLimiter({ windowMs: 60 * 60e3, max: 10, keyFn: authUserKey });
const verifyCodeLimiter = makeLimiter({ windowMs: 15 * 60e3, max: 20, keyFn: authUserKey });
const resendCodeLimiter = makeLimiter({ windowMs: 15 * 60e3, max: 6, keyFn: authUserKey });
/* مزامنة الكشوف: نداءات كتير في الدقيقة عادي، فالسقف واسع بس مش مفتوح */
const reportLimiter = makeLimiter({ windowMs: 15 * 60e3, max: 300, keyFn: authUserKey });
const AUTH_LIMITERS = {
  saveReport: reportLimiter,
  listReports: reportLimiter,
  getReport: reportLimiter,
  deleteReport: reportLimiter,
  changePassword: makeLimiter({ windowMs: 15 * 60e3, max: 10, keyFn: authUserKey }),
  passwordChangeStart: startCodeLimiter,
  passwordChangeVerify: verifyCodeLimiter,
  passwordChangeResend: resendCodeLimiter
};

/* كل عملية كشوف ليها سقف زمني: لو القاعدة معلّقة، الطلب بيرجع 503 برسالة واضحة
   بدل ما يعلّق لحد مهلة التطبيق. وأول تعليق بيوقف المسار 30 ثانية عشان الطلبات
   ما تتراكمش على نفس القفل. */
async function guardedOp(op, fn, req, res, payload, id, user) {
  if (!REPORT_OPS.has(op)) return fn(req, res, payload, id, user);
  if (Date.now() < reportsBusyUntil) {
    return fail(res, 503, "قاعدة البيانات مش بترد دلوقتي. حاول تاني بعد شوية.");
  }
  try {
    return await withTimeout(Promise.resolve(fn(req, res, payload, id, user)), DB_OP_TIMEOUT_MS + 5000, op);
  } catch (e) {
    if (e && e.code === "DB_TIMEOUT") {
      console.error("[db] report op timed out:", op);
      reportsBusyUntil = Date.now() + 30000;
      if (!res.headersSent) return fail(res, 503, "قاعدة البيانات مش بترد دلوقتي. حاول تاني بعد شوية.");
      return;
    }
    throw e;
  }
}

app.post("/api", async (req, res) => {
  const op = String((req.body && req.body.op) || "");
  const payload = (req.body && req.body.payload) || {};
  const id = (req.body && req.body.id) || "";
  const fn = OPS[op];
  if (!fn) return fail(res, 404, "غير موجود");

  try {
    await ready();
    if (ADMIN_OPS.has(op)) {
      const user = getUser(req);
      if (!user) return fail(res, 401, "الجلسة انتهت. اعمل خروج وادخل تاني.");
      /* الدور بيتقرأ من قاعدة البيانات كل مرة، فتعيين مدير أو إيقافه بيسري فوراً
         ومش محتاج حد يعمل دخول تاني. صاحب المركز مدير دايماً. */
      const db = getPool();
      const { rows } = await db.query("SELECT id,email,role,active FROM users WHERE id = $1", [user.id]);
      const row = rows[0];
      if (!row) return fail(res, 401, "الحساب مش موجود على السيرفر. اعمل خروج وادخل تاني.");
      if (row.active === false) return fail(res, 403, "الحساب موقوف");
      const role = isOwnerEmail(row.email) ? "admin" : row.role;
      if (role !== "admin") return fail(res, 403, "للمدير فقط");
      return await fn(req, res, payload, id, { ...user, role, email: row.email });
    }
    if (AUTH_OPS.has(op)) {
      const user = getUser(req);
      if (!user) return fail(res, 401, "الجلسة انتهت. اعمل خروج وادخل تاني.");
      /* عمليات الكشوف بتتحكم بالدور الحقيقي من قاعدة البيانات مش بالدور اللي في التوكن */
      if (REPORT_OPS.has(op)) {
        const db = getPool();
        const { rows } = await db.query("SELECT email,role,active FROM users WHERE id = $1", [user.id]);
        const row = rows[0];
        if (!row) return fail(res, 401, "الحساب مش موجود على السيرفر. اعمل خروج وادخل تاني.");
        if (row.active === false) return fail(res, 403, "الحساب موقوف");
        user.role = isOwnerEmail(row.email) ? "admin" : row.role;
        user.email = row.email;
      }
      const limiter = AUTH_LIMITERS[op] || verifyCodeLimiter;
      return limiter(req, res, () => guardedOp(op, fn, req, res, payload, id, user));
    }
    const limiter = op === "login" ? loginLimiter : op === "register" ? registerLimiter : op === "forgot" ? forgotLimiter : op === "reset" ? resetLimiter : null;
    if (limiter) return limiter(req, res, () => fn(req, res, payload, id));
    return await fn(req, res, payload, id);
  } catch (e) {
    console.error(e);
    if (!res.headersSent) fail(res, 500, "خطأ في الخادم");
  }
});

app.get("/api/health", (req, res) => res.json({ ok: true }));

module.exports = app;
