const express = require("express");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { getPool, ready } = require("./db");

const MIN_PASS = 8;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(48).toString("hex");
if (!process.env.JWT_SECRET) console.warn("[auth] JWT_SECRET مش متحدد — السر هيتغير مع كل تشغيل والجلسات هتبوظ.");

const app = express();
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  next();
});
app.use(express.json({ limit: "32kb" }));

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
    const token = jwt.sign({ id: u.id, email: u.email, role: u.role, name: u.name }, JWT_SECRET, { expiresIn: "7d" });
    res.json({ token, user: { id: u.id, name: u.name, email: u.email, role: u.role } });
  },

  async forgot(req, res, p) {
    const email = norm(p.email);
    const generic = { message: "لو الحساب موجود، اتولّد رمز تحقق. الرمز بيظهر في صفحة Logs." };
    if (!validEmail(email)) return res.json(generic);
    const db = getPool();
    const { rowCount } = await db.query("SELECT 1 FROM users WHERE email = $1", [email]);
    if (!rowCount) return res.json(generic);
    const code = String(crypto.randomInt(100000, 1000000));
    await db.query("DELETE FROM otps WHERE email = $1", [email]);
    await db.query("INSERT INTO otps (email,code,expires_at,attempts) VALUES ($1,$2,$3,0)", [email, code, Date.now() + 10 * 60 * 1000]);
    console.log("RESET CODE for " + email + ": " + code);
    res.json(generic);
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

  async overview(req, res) {
    const db = getPool();
    const users = (await db.query("SELECT id,name,email,role,active,last_login,created_at FROM users ORDER BY created_at")).rows;
    const logs = (await db.query("SELECT ts,email,status FROM login_logs ORDER BY ts DESC LIMIT 50")).rows;
    res.json({
      users: users.map((u) => ({ id: u.id, name: u.name, email: u.email, role: u.role, active: u.active, lastLogin: u.last_login })),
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

  async adminToggle(req, res, p, id) {
    const db = getPool();
    const { rows } = await db.query("SELECT id,email,role,active FROM users WHERE id = $1", [id]);
    const u = rows[0];
    if (!u) return fail(res, 404, "المستخدم غير موجود");
    if (u.role === "admin") return fail(res, 400, "لا يمكن تعطيل المدير");
    const upd = await db.query("UPDATE users SET active = NOT active WHERE id = $1 RETURNING active", [u.id]);
    await db.query("INSERT INTO login_logs (email,status) VALUES ($1,$2)", [u.email, upd.rows[0].active ? "ADMIN_ENABLE" : "ADMIN_DISABLE"]);
    res.json({ active: upd.rows[0].active });
  }
};

const ADMIN_OPS = new Set(["overview", "adminReset", "adminToggle"]);

const loginLimiter = makeLimiter({ windowMs: 15 * 60e3, max: 10, keyFn: (r) => r.ip + "|" + norm(r.body && r.body.payload && r.body.payload.email) });
const registerLimiter = makeLimiter({ windowMs: 60 * 60e3, max: 10 });
const forgotLimiter = makeLimiter({ windowMs: 15 * 60e3, max: 3, keyFn: (r) => norm(r.body && r.body.payload && r.body.payload.email) || r.ip });
const resetLimiter = makeLimiter({ windowMs: 15 * 60e3, max: 10, keyFn: (r) => norm(r.body && r.body.payload && r.body.payload.email) || r.ip });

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
      if (!user) return fail(res, 401, "غير مصرح");
      if (user.role !== "admin") return fail(res, 403, "للمدير فقط");
      return await fn(req, res, payload, id);
    }
    const limiter = op === "login" ? loginLimiter : op === "register" ? registerLimiter : op === "forgot" ? forgotLimiter : op === "reset" ? resetLimiter : null;
    if (limiter) return limiter(req, res, () => fn(req, res, payload, id));
    return await fn(req, res, payload, id);
  } catch (e) {
    console.error(e);
    fail(res, 500, "خطأ في الخادم");
  }
});

app.get("/api/health", (req, res) => res.json({ ok: true }));

module.exports = app;
