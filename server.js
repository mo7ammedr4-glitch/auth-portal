require("dotenv").config();
const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.disable("x-powered-by");

const PORT = process.env.PORT || 3000;
const ENV_PATH = path.join(__dirname, ".env");
const DB_PATH = path.join(__dirname, "db.json");
const MIN_PASS = 8;

/* ---------- secret ---------- */
function getJwtSecret() {
  let secret = process.env.JWT_SECRET;
  const weak = !secret || secret === "change_this_secret_in_prod" || secret.length < 32;
  if (!weak) return secret;

  secret = crypto.randomBytes(48).toString("hex");
  try {
    let content = fs.existsSync(ENV_PATH) ? fs.readFileSync(ENV_PATH, "utf8") : "";
    if (/^JWT_SECRET=.*$/m.test(content)) {
      content = content.replace(/^JWT_SECRET=.*$/m, "JWT_SECRET=" + secret);
    } else {
      if (content && !content.endsWith("\n")) content += "\n";
      content += "JWT_SECRET=" + secret + "\n";
    }
    fs.writeFileSync(ENV_PATH, content);
    console.log("[auth] تم توليد JWT_SECRET قوي وحفظه في .env");
  } catch (e) {
    console.warn("[auth] تعذّر حفظ JWT_SECRET في .env، سيُستخدم سر مؤقت لهذه الجلسة فقط.");
  }
  return secret;
}
const JWT_SECRET = getJwtSecret();

/* ---------- db ---------- */
function genPassword(len = 12) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
  let out = "";
  for (let i = 0; i < len; i++) out += alphabet[crypto.randomInt(alphabet.length)];
  return out;
}

function loadDb() {
  if (!fs.existsSync(DB_PATH)) {
    const adminPass = process.env.ADMIN_PASSWORD || genPassword(14);
    const initial = {
      users: [
        {
          id: crypto.randomUUID(),
          name: "المدير العام",
          email: "admin@example.com",
          role: "admin",
          active: true,
          lastLogin: null,
          passHash: bcrypt.hashSync(adminPass, 12)
        }
      ],
      logs: [],
      otps: {}
    };
    fs.writeFileSync(DB_PATH, JSON.stringify(initial, null, 2));
    if (!process.env.ADMIN_PASSWORD) {
      console.log("\n==================================================");
      console.log(" كلمة مرور المدير التي تم إنشاؤها: " + adminPass);
      console.log(" سجّلها الآن وغيّرها بعد أول دخول.");
      console.log(" (لتغييرها لاحقاً: node reset-admin.js \"كلمة المرور الجديدة\")");
      console.log("==================================================\n");
    }
    return initial;
  }
  return JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
}

function saveDb(db) {
  const tmp = DB_PATH + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_PATH);
}

function normEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
}

function addLog(db, email, status) {
  db.logs.unshift({ time: new Date().toISOString(), email, status });
  db.logs = db.logs.slice(0, 200);
}

/* ---------- rate limiting ---------- */
function makeLimiter({ windowMs, max, keyFn }) {
  const hits = new Map();
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (now - v.start > windowMs) hits.delete(k);
  }, 60 * 1000);
  if (timer.unref) timer.unref();

  return function (req, res, next) {
    const key = keyFn ? keyFn(req) : req.ip;
    const now = Date.now();
    let rec = hits.get(key);
    if (!rec || now - rec.start > windowMs) {
      rec = { start: now, count: 0 };
      hits.set(key, rec);
    }
    rec.count++;
    if (rec.count > max) {
      const waitMin = Math.ceil((windowMs - (now - rec.start)) / 60000);
      return res
        .status(429)
        .json({ error: "محاولات كثيرة. حاول تاني بعد " + waitMin + " دقيقة." });
    }
    next();
  };
}

const loginLimiter = makeLimiter({
  windowMs: 15 * 60 * 1000,
  max: 10,
  keyFn: (req) => req.ip + "|" + normEmail(req.body && req.body.email)
});

const registerLimiter = makeLimiter({ windowMs: 60 * 60 * 1000, max: 10 });

const forgotLimiter = makeLimiter({
  windowMs: 15 * 60 * 1000,
  max: 3,
  keyFn: (req) => normEmail(req.body && req.body.email) || req.ip
});

const resetLimiter = makeLimiter({
  windowMs: 15 * 60 * 1000,
  max: 10,
  keyFn: (req) => normEmail(req.body && req.body.email) || req.ip
});

/* ---------- middleware ---------- */
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
  next();
});

if (process.env.CORS_ORIGIN) {
  const origins = process.env.CORS_ORIGIN.split(",").map((s) => s.trim()).filter(Boolean);
  app.use(require("cors")({ origin: origins }));
}

app.use(express.json({ limit: "32kb" }));
app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));

function authRequired(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "غير مصرح" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "الجلسة منتهية" });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "للمدير فقط" });
  next();
}

/* ---------- routes ---------- */
app.post("/api/register", registerLimiter, (req, res) => {
  const name = String(req.body.name || "").trim().slice(0, 80);
  const email = normEmail(req.body.email);
  const password = String(req.body.password || "");

  if (!name || !validEmail(email) || password.length < MIN_PASS) {
    return res
      .status(400)
      .json({ error: "بيانات غير مكتملة أو كلمة المرور أقل من " + MIN_PASS + " أحرف" });
  }

  const db = loadDb();
  if (db.users.some((u) => u.email === email)) {
    return res.status(409).json({ error: "البريد الإلكتروني مسجل مسبقاً" });
  }

  db.users.push({
    id: crypto.randomUUID(),
    name,
    email,
    role: "user",
    active: true,
    lastLogin: null,
    passHash: bcrypt.hashSync(password, 12)
  });
  addLog(db, email, "REGISTER_OK");
  saveDb(db);

  res.status(201).json({ message: "تم إنشاء الحساب بنجاح" });
});

app.post("/api/login", loginLimiter, (req, res) => {
  const email = normEmail(req.body.email);
  const password = String(req.body.password || "");

  const db = loadDb();
  const user = db.users.find((u) => u.email === email);

  if (!user || !bcrypt.compareSync(password, user.passHash)) {
    addLog(db, email, "LOGIN_FAIL");
    saveDb(db);
    return res.status(401).json({ error: "البريد الإلكتروني أو كلمة المرور غير صحيحة" });
  }

  if (!user.active) {
    addLog(db, email, "LOGIN_BLOCKED");
    saveDb(db);
    return res.status(403).json({ error: "الحساب موقوف" });
  }

  user.lastLogin = new Date().toISOString();
  addLog(db, email, "LOGIN_OK");
  saveDb(db);

  const token = jwt.sign(
    { id: user.id, email: user.email, role: user.role, name: user.name },
    JWT_SECRET,
    { expiresIn: "7d" }
  );

  res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
});

/* لا يوجد مزوّد بريد مربوط، فالرمز يُطبع في طرفية الخادم فقط ولا يُعاد في الرد أبداً */
app.post("/api/forgot-password", forgotLimiter, (req, res) => {
  const email = normEmail(req.body.email);
  const generic = {
    message: "لو الحساب موجود، اتولّد رمز تحقق. الرمز بيظهر في طرفية الخادم (Console)."
  };

  if (!validEmail(email)) return res.json(generic);

  const db = loadDb();
  const user = db.users.find((u) => u.email === email);
  if (!user) return res.json(generic);

  const code = String(crypto.randomInt(100000, 1000000));
  db.otps[email] = { code, expiresAt: Date.now() + 10 * 60 * 1000, attempts: 0 };
  addLog(db, email, "RESET_CODE_ISSUED");
  saveDb(db);

  console.log("\n------------------------------------------");
  console.log(" رمز استعادة كلمة المرور لـ " + email + ": " + code);
  console.log(" صالح 10 دقايق.");
  console.log("------------------------------------------\n");

  res.json(generic);
});

app.post("/api/reset-password", resetLimiter, (req, res) => {
  const email = normEmail(req.body.email);
  const code = String(req.body.code || "").trim();
  const newPassword = String(req.body.newPassword || "");

  if (newPassword.length < MIN_PASS) {
    return res.status(400).json({ error: "كلمة المرور يجب أن تكون " + MIN_PASS + " أحرف على الأقل" });
  }

  const db = loadDb();
  const otp = db.otps[email];
  if (!otp || Date.now() > otp.expiresAt) {
    return res.status(400).json({ error: "رمز التحقق غير صحيح أو منتهي" });
  }
  if (otp.attempts >= 5) {
    delete db.otps[email];
    saveDb(db);
    return res.status(400).json({ error: "محاولات كثيرة على الرمز. اطلب رمز جديد." });
  }
  if (otp.code !== code) {
    otp.attempts = (otp.attempts || 0) + 1;
    saveDb(db);
    return res.status(400).json({ error: "رمز التحقق غير صحيح أو منتهي" });
  }

  const user = db.users.find((u) => u.email === email);
  if (!user) {
    delete db.otps[email];
    saveDb(db);
    return res.status(400).json({ error: "رمز التحقق غير صحيح أو منتهي" });
  }

  user.passHash = bcrypt.hashSync(newPassword, 12);
  delete db.otps[email];
  addLog(db, email, "PASSWORD_RESET_OK");
  saveDb(db);

  res.json({ message: "تم تحديث كلمة المرور بنجاح" });
});

app.get("/api/admin/overview", authRequired, adminOnly, (req, res) => {
  const db = loadDb();
  const users = db.users.map(({ passHash, ...safe }) => safe);
  res.json({ users, logs: db.logs.slice(0, 50) });
});

app.post("/api/admin/users/:id/reset-password", authRequired, adminOnly, (req, res) => {
  const newPassword = String(req.body.newPassword || "");
  if (newPassword.length < MIN_PASS) {
    return res.status(400).json({ error: "كلمة المرور قصيرة (الحد " + MIN_PASS + ")" });
  }
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: "المستخدم غير موجود" });

  user.passHash = bcrypt.hashSync(newPassword, 12);
  addLog(db, user.email, "ADMIN_RESET_PASSWORD");
  saveDb(db);
  res.json({ message: "تم تعيين كلمة المرور الجديدة" });
});

app.patch("/api/admin/users/:id/toggle", authRequired, adminOnly, (req, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: "المستخدم غير موجود" });
  if (user.role === "admin") return res.status(400).json({ error: "لا يمكن تعطيل المدير" });

  user.active = !user.active;
  addLog(db, user.email, user.active ? "ADMIN_ENABLE" : "ADMIN_DISABLE");
  saveDb(db);
  res.json({ active: user.active });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "خطأ في الخادم" });
});

loadDb(); // يهيّئ قاعدة البيانات وأول حساب مدير عند أول تشغيل

app.listen(PORT, () => {
  console.log("Server running on http://localhost:" + PORT);
});
