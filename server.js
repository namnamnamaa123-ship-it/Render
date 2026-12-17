require("dotenv").config();

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "licenses.json");

if (!process.env.ADMIN_PASSWORD || !process.env.SESSION_SECRET) {
  console.error("Missing ADMIN_PASSWORD or SESSION_SECRET. Copy .env.example to .env and configure it.");
  process.exit(1);
}
if (process.env.NODE_ENV === "production" && process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be at least 32 characters in production.");
  process.exit(1);
}

fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({ licenses: [] }, null, 2));

function readDb() {
  try { return JSON.parse(fs.readFileSync(DB_FILE, "utf8")); }
  catch { return { licenses: [] }; }
}
function writeDb(db) {
  const tmp = DB_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DB_FILE);
}
function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}
function newKey() {
  const raw = crypto.randomBytes(16).toString("hex").toUpperCase();
  return "LIQI-" + raw.match(/.{1,4}/g).join("-");
}
function adminOnly(req, res, next) {
  if (req.session && req.session.admin === true) return next();
  return res.status(401).json({ ok: false, message: "Bạn cần đăng nhập quản trị." });
}
function safeLicense(item) {
  return {
    id: item.id,
    keyHint: item.keyHint,
    createdAt: item.createdAt,
    expiresAt: item.expiresAt,
    active: item.active,
    deviceId: item.deviceId || null,
    lastUsedAt: item.lastUsedAt || null
  };
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  name: "liqi_admin_session",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const activateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { valid: false, message: "Quá nhiều yêu cầu. Vui lòng thử lại sau." }
});

app.get("/api/health", (req, res) => res.json({ ok: true, service: "LIQI License API" }));

// Public endpoint: app sends { key, deviceId }.
app.post("/api/license/activate", activateLimiter, (req, res) => {
  const key = String(req.body?.key || "").trim().toUpperCase();
  const deviceId = String(req.body?.deviceId || "").trim();

  if (!key || !deviceId || key.length > 100 || deviceId.length > 200) {
    return res.status(400).json({ valid: false, message: "Thiếu key hoặc deviceId không hợp lệ." });
  }

  const db = readDb();
  const license = db.licenses.find(x => x.keyHash === sha256(key));
  if (!license) return res.status(403).json({ valid: false, message: "Key không tồn tại." });
  if (!license.active) return res.status(403).json({ valid: false, message: "Key đã bị khóa." });
  if (license.expiresAt && Date.now() > Date.parse(license.expiresAt)) {
    return res.status(403).json({ valid: false, message: "Key đã hết hạn.", expiresAt: license.expiresAt });
  }
  if (license.deviceId && license.deviceId !== deviceId) {
    return res.status(403).json({ valid: false, message: "Key đã được liên kết với thiết bị khác." });
  }

  if (!license.deviceId) license.deviceId = deviceId;
  license.lastUsedAt = new Date().toISOString();
  writeDb(db);

  return res.json({
    valid: true,
    message: "Kích hoạt thành công.",
    expiresAt: license.expiresAt,
    deviceId
  });
});

// Optional public verification endpoint. Uses same checks as activation.
app.post("/api/license/verify", activateLimiter, (req, res) => {
  const key = String(req.body?.key || "").trim().toUpperCase();
  const deviceId = String(req.body?.deviceId || "").trim();
  if (!key || !deviceId) return res.status(400).json({ valid: false, message: "Thiếu key hoặc deviceId." });

  const db = readDb();
  const license = db.licenses.find(x => x.keyHash === sha256(key));
  const valid = !!license && license.active &&
    (!license.expiresAt || Date.now() <= Date.parse(license.expiresAt)) &&
    (!license.deviceId || license.deviceId === deviceId);

  return res.status(valid ? 200 : 403).json({
    valid,
    message: valid ? "Key hợp lệ." : "Key không hợp lệ, đã hết hạn, bị khóa hoặc sai thiết bị.",
    expiresAt: license?.expiresAt || null
  });
});

// Admin authentication
app.post("/api/admin/login", async (req, res) => {
  const username = String(req.body?.username || "");
  const password = String(req.body?.password || "");
  const expectedUser = process.env.ADMIN_USERNAME || "admin";
  const userOk = crypto.timingSafeEqual(
    Buffer.from(username.padEnd(256).slice(0, 256)),
    Buffer.from(expectedUser.padEnd(256).slice(0, 256))
  );
  // Password is compared without storing it in the source. Configure a strong env password.
  const passOk = password.length === process.env.ADMIN_PASSWORD.length &&
    crypto.timingSafeEqual(Buffer.from(password), Buffer.from(process.env.ADMIN_PASSWORD));
  if (!userOk || !passOk) return res.status(401).json({ ok: false, message: "Sai tài khoản hoặc mật khẩu." });

  req.session.admin = true;
  return res.json({ ok: true });
});
app.post("/api/admin/logout", adminOnly, (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});
app.get("/api/admin/me", adminOnly, (req, res) => res.json({ ok: true }));

// Create a license: { durationDays: 7|30|90|365|0 }; 0 = permanent.
app.post("/api/admin/keys", adminOnly, (req, res) => {
  const durationDays = Number(req.body?.durationDays);
  if (![0, 7, 30, 90, 365].includes(durationDays)) {
    return res.status(400).json({ ok: false, message: "Thời hạn phải là 7, 30, 90, 365 ngày hoặc 0 (vĩnh viễn)." });
  }

  const key = newKey();
  const now = new Date();
  const expiresAt = durationDays === 0 ? null : new Date(now.getTime() + durationDays * 86400000).toISOString();
  const item = {
    id: crypto.randomUUID(),
    keyHash: sha256(key),
    keyHint: key.slice(-4),
    createdAt: now.toISOString(),
    expiresAt,
    active: true,
    deviceId: null,
    lastUsedAt: null
  };
  const db = readDb();
  db.licenses.unshift(item);
  writeDb(db);
  // Plain key is returned once only. Only its hash is stored.
  res.status(201).json({ ok: true, key, license: safeLicense(item) });
});

app.get("/api/admin/keys", adminOnly, (req, res) => {
  const db = readDb();
  res.json({ ok: true, keys: db.licenses.map(safeLicense) });
});

app.patch("/api/admin/keys/:id", adminOnly, (req, res) => {
  const db = readDb();
  const item = db.licenses.find(x => x.id === req.params.id);
  if (!item) return res.status(404).json({ ok: false, message: "Không tìm thấy key." });

  if (typeof req.body?.active === "boolean") item.active = req.body.active;
  if (req.body?.unlinkDevice === true) item.deviceId = null;
  writeDb(db);
  res.json({ ok: true, license: safeLicense(item) });
});

app.use(express.static(path.join(__dirname, "public")));
app.listen(PORT, () => console.log(`LIQI Key API running at http://localhost:${PORT}`));
