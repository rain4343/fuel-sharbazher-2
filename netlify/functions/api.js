// API ی سیستەمی سوتەمەن: داتابەیسی هاوبەش + لۆگینی ئەندامان + ڕۆڵ (admin / member)
const { Pool } = require("pg");
const crypto = require("crypto");

let pool = null;
let ready = false;

function getPool() {
  if (!pool) {
    const url = process.env.NETLIFY_DATABASE_URL || process.env.DATABASE_URL;
    if (!url) throw new Error("NETLIFY_DATABASE_URL نەدۆزرایەوە");
    pool = new Pool({ connectionString: url, ssl: { rejectUnauthorized: false }, max: 3 });
  }
  return pool;
}

async function init() {
  if (ready) return;
  const p = getPool();
  await p.query(`CREATE TABLE IF NOT EXISTS app_users (
    id SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member',
    pass_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT now())`);
  await p.query(`CREATE TABLE IF NOT EXISTS app_state (
    id INT PRIMARY KEY,
    data JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ DEFAULT now(),
    updated_by TEXT)`);
  await p.query(`INSERT INTO app_state (id, data) VALUES (1, '{}'::jsonb) ON CONFLICT (id) DO NOTHING`);
  ready = true;
}

// ---------- پاسۆرد ----------
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(pw), salt, 64).toString("hex");
  return `${salt}:${hash}`;
}
function checkPassword(pw, stored) {
  const [salt, hash] = String(stored).split(":");
  if (!salt || !hash) return false;
  const h = crypto.scryptSync(String(pw), salt, 64);
  const b = Buffer.from(hash, "hex");
  return b.length === h.length && crypto.timingSafeEqual(b, h);
}

// ---------- تۆکن (HMAC) ----------
function secret() {
  const s = process.env.JWT_SECRET;
  if (!s || s.length < 16) throw new Error("JWT_SECRET لە Netlify دابنێ (لانی کەم ١٦ پیت)");
  return s;
}
function sign(payload) {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 12 * 3600 * 1000 })).toString("base64url");
  const sig = crypto.createHmac("sha256", secret()).update(body).digest("base64url");
  return `${body}.${sig}`;
}
function verify(token) {
  if (!token || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  const good = crypto.createHmac("sha256", secret()).update(body).digest("base64url");
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  const p = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  if (!p.exp || p.exp < Date.now()) return null;
  return p;
}

function json(status, obj) {
  return { statusCode: status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }, body: JSON.stringify(obj) };
}

exports.handler = async (event) => {
  try {
    await init();
    const m = (event.path || "").match(/\/api\/?(.*)$/);
    const route = (m ? m[1] : "").replace(/\/+$/, "");
    const method = event.httpMethod;
    const body = event.body ? JSON.parse(event.body) : {};
    const auth = (event.headers.authorization || event.headers.Authorization || "").replace(/^Bearer\s+/i, "");
    const user = verify(auth);
    const p = getPool();

    // وضعیت: آیا هیچ یوزەرێک هەیە؟
    if (route === "status" && method === "GET") {
      const r = await p.query("SELECT COUNT(*)::int AS n FROM app_users");
      return json(200, { hasUsers: r.rows[0].n > 0 });
    }

    // یەکەمجار: دروستکردنی ئەدمینی سەرەکی
    if (route === "setup" && method === "POST") {
      const r = await p.query("SELECT COUNT(*)::int AS n FROM app_users");
      if (r.rows[0].n > 0) return json(403, { error: "پێشتر ئەدمین دروست کراوە" });
      const { username, name, password } = body;
      if (!username || !password || password.length < 6) return json(400, { error: "ناو و وشەی نهێنی (٦ پیت) پێویستە" });
      await p.query("INSERT INTO app_users (username, name, role, pass_hash) VALUES ($1,$2,'admin',$3)",
        [String(username).trim().toLowerCase(), String(name || username), hashPassword(password)]);
      return json(200, { ok: true });
    }

    // لۆگین
    if (route === "login" && method === "POST") {
      const r = await p.query("SELECT * FROM app_users WHERE username=$1", [String(body.username || "").trim().toLowerCase()]);
      const u = r.rows[0];
      if (!u || !checkPassword(body.password || "", u.pass_hash)) return json(401, { error: "یوزەر یان وشەی نهێنی هەڵەیە" });
      const token = sign({ u: u.username, r: u.role, n: u.name });
      return json(200, { token, user: { username: u.username, name: u.name, role: u.role } });
    }

    if (!user) return json(401, { error: "پێویستە بچیتە ژوورەوە" });

    if (route === "me" && method === "GET") {
      return json(200, { user: { username: user.u, name: user.n, role: user.r } });
    }

    // داتای هاوبەش
    if (route === "state" && method === "GET") {
      const r = await p.query("SELECT data, updated_at, updated_by FROM app_state WHERE id=1");
      return json(200, { data: r.rows[0].data, updatedAt: r.rows[0].updated_at, updatedBy: r.rows[0].updated_by });
    }
    if (route === "state" && method === "PUT") {
      if (!body.data || typeof body.data !== "object" || !Array.isArray(body.data.schools)) return json(400, { error: "داتای نادروست" });
      await p.query("UPDATE app_state SET data=$1, updated_at=now(), updated_by=$2 WHERE id=1", [JSON.stringify(body.data), user.u]);
      return json(200, { ok: true });
    }

    // بەڕێوەبردنی ئەندامان (تەنها ئەدمین)
    if (route.startsWith("users")) {
      if (user.r !== "admin") return json(403, { error: "تەنها ئەدمین دەتوانێت" });
      if (route === "users" && method === "GET") {
        const r = await p.query("SELECT username, name, role, created_at FROM app_users ORDER BY id");
        return json(200, { users: r.rows });
      }
      if (route === "users/create" && method === "POST") {
        const username = String(body.username || "").trim().toLowerCase();
        if (!/^[a-z0-9._-]{3,32}$/.test(username)) return json(400, { error: "ناوی یوزەر: پیتی لاتینی، ژمارە، . _ - (٣ بۆ ٣٢)" });
        if (!body.password || String(body.password).length < 6) return json(400, { error: "وشەی نهێنی لانی کەم ٦ پیت" });
        const role = body.role === "admin" ? "admin" : "member";
        try {
          await p.query("INSERT INTO app_users (username, name, role, pass_hash) VALUES ($1,$2,$3,$4)",
            [username, String(body.name || username), role, hashPassword(body.password)]);
        } catch (e) {
          if (e.code === "23505") return json(409, { error: "ئەم یوزەرە پێشتر هەیە" });
          throw e;
        }
        return json(200, { ok: true });
      }
      if (route === "users/password" && method === "POST") {
        if (!body.password || String(body.password).length < 6) return json(400, { error: "وشەی نهێنی لانی کەم ٦ پیت" });
        await p.query("UPDATE app_users SET pass_hash=$1 WHERE username=$2", [hashPassword(body.password), String(body.username)]);
        return json(200, { ok: true });
      }
      if (route === "users/delete" && method === "POST") {
        if (body.username === user.u) return json(400, { error: "ناتوانیت خۆت بسڕیتەوە" });
        await p.query("DELETE FROM app_users WHERE username=$1", [String(body.username)]);
        return json(200, { ok: true });
      }
    }

    if (route === "logout") return json(200, { ok: true });
    return json(404, { error: "ڕێگا نەدۆزرایەوە" });
  } catch (e) {
    return json(500, { error: e.message || "هەڵەی سێرڤەر" });
  }
};
