const { Pool } = require("pg");

let pool = global.__TEST_POOL__ || null;

function getPool() {
  if (pool) return pool;
  const url =
    process.env.DATABASE_URL ||
    process.env.POSTGRES_URL ||
    process.env.POSTGRES_PRISMA_URL ||
    process.env.DATABASE_URL_UNPOOLED;
  if (!url) throw new Error("DATABASE_URL مش متحدد");
  const local = /localhost|127\.0\.0\.1/.test(url);
  pool = new Pool({
    connectionString: url,
    max: 3,
    ssl: local ? undefined : { rejectUnauthorized: false }
  });
  return pool;
}

let initPromise = null;

async function init() {
  const p = getPool();
  await p.query(`
    CREATE TABLE IF NOT EXISTS users (
      id uuid PRIMARY KEY,
      name text NOT NULL,
      email text UNIQUE NOT NULL,
      role text NOT NULL DEFAULT 'user',
      active boolean NOT NULL DEFAULT true,
      last_login timestamptz,
      pass_hash text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS login_logs (
      id bigserial PRIMARY KEY,
      ts timestamptz NOT NULL DEFAULT now(),
      email text,
      status text
    );
    CREATE TABLE IF NOT EXISTS otps (
      email text PRIMARY KEY,
      code text NOT NULL,
      expires_at bigint NOT NULL,
      attempts int NOT NULL DEFAULT 0
    );
  `);

  const { rows } = await p.query("SELECT count(*)::int AS n FROM users WHERE role = 'admin'");
  if (rows[0].n === 0) {
    const bcrypt = require("bcryptjs");
    const crypto = require("crypto");
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
    let pass = process.env.ADMIN_PASSWORD || "";
    if (!pass) {
      pass = "";
      for (let i = 0; i < 14; i++) pass += alphabet[crypto.randomInt(alphabet.length)];
    }
    await p.query(
      "INSERT INTO users (id, name, email, role, active, pass_hash) VALUES ($1,$2,$3,'admin',true,$4) ON CONFLICT (email) DO NOTHING",
      [crypto.randomUUID(), "المدير العام", "admin@example.com", bcrypt.hashSync(pass, 12)]
    );
    if (!process.env.ADMIN_PASSWORD) {
      console.log("\n==================================================");
      console.log(" كلمة مرور المدير: " + pass);
      console.log(" البريد: admin@example.com — غيّرها بعد أول دخول.");
      console.log("==================================================\n");
    }
  }

  // حسابات المالك بتترقّى لمدير تلقائيًا مع كل تشغيل
  const OWNER_EMAILS = ["mo7ammed.2628@gmail.com"];
  if (OWNER_EMAILS.length) {
    await p.query("UPDATE users SET role = 'admin' WHERE lower(email) = ANY($1)", [OWNER_EMAILS]);
  }
}

function ready() {
  if (!initPromise) initPromise = init().catch((e) => { initPromise = null; throw e; });
  return initPromise;
}

module.exports = { getPool, ready };
