// Customer accounts, profile and booking history. Uses Node's built-in SQLite and crypto, no extra packages.
const { DatabaseSync } = require("node:sqlite");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

function createAccounts({ dbPath, secret }) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");
  db.exec(`
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY, customer_no TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL COLLATE NOCASE, phone TEXT, dob TEXT NOT NULL,
      salt TEXT NOT NULL, hash TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS bookings(
      id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      ref TEXT NOT NULL, kind TEXT NOT NULL, trip TEXT NOT NULL, details TEXT,
      base REAL, fee REAL, total REAL, method TEXT, status TEXT, created_at TEXT NOT NULL,
      UNIQUE(user_id, ref));
  `);

  // Older databases get the new column; the manager area adds its own tables.
  if (!db.prepare("PRAGMA table_info(users)").all().some((c) => c.name === "token_version"))
    db.exec("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0");
  db.exec(`
    CREATE TABLE IF NOT EXISTS admins(
      id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL COLLATE NOCASE, salt TEXT NOT NULL, hash TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY, at TEXT NOT NULL, admin TEXT NOT NULL, action TEXT NOT NULL, target TEXT);
  `);

  const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64);
  const pub = (u) => ({ customerNo: u.customer_no, name: u.name, email: u.email, phone: u.phone || "", dob: u.dob, createdAt: u.created_at });

  // ---- validation ----
  const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  const clean = (v, max) => String(v == null ? "" : v).trim().slice(0, max);
  function validDob(s) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
    const d = new Date(s + "T00:00:00Z");
    return !isNaN(d) && d.toISOString().slice(0, 10) === s && s >= "1900-01-01" && s <= new Date().toISOString().slice(0, 10);
  }
  const validPhone = (s) => s === "" || /^[+0-9 ()\-]{6,25}$/.test(s);

  // ---- login attempt limiter: 10 tries per 15 minutes per address+email ----
  const tries = new Map();
  setInterval(() => tries.clear(), 15 * 60_000).unref();
  const tooMany = (k, max = 10) => { const n = (tries.get(k) || 0) + 1; tries.set(k, n); return n > max; };

  // ---- sessions: signed cookies. Customer: id.expiry.version.signature. Manager: a<id>.expiry.signature ----
  const sign = (t) => crypto.createHmac("sha256", secret).update(t).digest("base64url");
  const same = (x, y) => x.length === y.length && crypto.timingSafeEqual(Buffer.from(x), Buffer.from(y));
  const makeSession = (u, days = 30) => { const p = u.id + "." + (Date.now() + days * 864e5) + "." + (u.token_version || 0); return p + "." + sign(p); };
  function readSession(cookieHeader) {
    const m = /(?:^|;\s*)ct_session=([^;]+)/.exec(cookieHeader || "");
    if (!m) return null;
    const parts = m[1].split(".");
    if (parts.length !== 4) return null;
    const [id, exp, ver, sig] = parts;
    if (!same(sig, sign(id + "." + exp + "." + ver)) || Number(exp) < Date.now()) return null;
    const u = byId(Number(id));
    return u && (u.token_version || 0) === Number(ver) ? u.id : null; // a deleted account or a reset password ends the session
  }
  const makeAdminSession = (a) => { const p = "a" + a.id + "." + (Date.now() + 8 * 36e5); return p + "." + sign("admin|" + p); };
  function readAdminSession(cookieHeader) {
    const m = /(?:^|;\s*)ct_admin=([^;]+)/.exec(cookieHeader || "");
    if (!m) return null;
    const [aid, exp, sig] = m[1].split(".");
    if (!aid || !exp || !sig || aid[0] !== "a" || !same(sig, sign("admin|" + aid + "." + exp)) || Number(exp) < Date.now()) return null;
    const a = db.prepare("SELECT * FROM admins WHERE id=?").get(Number(aid.slice(1)));
    return a ? { id: a.id, email: a.email } : null;
  }

  const byId = (id) => db.prepare("SELECT * FROM users WHERE id=?").get(id);
  const byEmail = (e) => db.prepare("SELECT * FROM users WHERE email=?").get(e);

  function createUser(b) {
    const name = clean(b.name, 100), email = clean(b.email, 200).toLowerCase(), pw = String(b.password || ""),
      dob = clean(b.dob, 10), phone = clean(b.phone, 25);
    if (name.length < 2) return { error: "Enter the full name." };
    if (!EMAIL.test(email)) return { error: "Enter a valid email address." };
    if (pw.length < 8 || pw.length > 200) return { error: "Use a password of 8 or more characters." };
    if (!validDob(dob)) return { error: "Enter the date of birth." };
    if (!validPhone(phone)) return { error: "Enter a valid phone number, or leave it empty." };
    if (byEmail(email)) return { error: "That email already has an account.", status: 409 };
    const salt = crypto.randomBytes(16).toString("hex"), hash = hashPw(pw, salt).toString("hex");
    for (let i = 0; i < 10; i++) {
      const no = "CT-" + crypto.randomInt(10_000_000, 100_000_000);
      try {
        const r = db.prepare("INSERT INTO users(customer_no,name,email,phone,dob,salt,hash,created_at) VALUES(?,?,?,?,?,?,?,?)")
          .run(no, name, email, phone, dob, salt, hash, new Date().toISOString());
        return { row: byId(Number(r.lastInsertRowid)) };
      } catch (e) {
        if (/customer_no/.test(String(e.message))) continue; // number already used, try another
        if (/UNIQUE/.test(String(e.message))) return { error: "That email already has an account.", status: 409 };
        throw e;
      }
    }
    throw new Error("Could not make a customer number");
  }

  function signup(b, ipKey) {
    const r = createUser(b);
    if (r.error) return { error: r.error === "That email already has an account." ? "That email already has an account. Log in instead." : r.error, status: r.status };
    return { user: pub(r.row), session: makeSession(r.row) };
  }

  function login(b, ipKey) {
    const email = clean(b.email, 200).toLowerCase(), pw = String(b.password || "");
    if (tooMany(ipKey + "|" + email)) return { error: "Too many attempts. Try again in 15 minutes.", status: 429 };
    const u = byEmail(email);
    // Do the same work whether or not the email exists.
    const salt = u ? u.salt : "0".repeat(32), got = hashPw(pw, salt), want = u ? Buffer.from(u.hash, "hex") : Buffer.alloc(64);
    if (!u || !crypto.timingSafeEqual(got, want)) return { error: "Wrong email or password.", status: 401 };
    return { user: pub(u), session: makeSession(u) };
  }

  const getUser = (id) => { const u = byId(id); return u ? pub(u) : null; };

  // Only email and phone can be changed here. Changing the email needs the current password.
  function updateUser(id, b) {
    const u = byId(id); if (!u) return { error: "Not logged in.", status: 401 };
    let email = u.email, phone = u.phone || "";
    if (b.phone !== undefined) { phone = clean(b.phone, 25); if (!validPhone(phone)) return { error: "Enter a valid phone number, or leave it empty." }; }
    if (b.email !== undefined) {
      const e = clean(b.email, 200).toLowerCase();
      if (!EMAIL.test(e)) return { error: "Enter a valid email address." };
      if (e !== u.email.toLowerCase()) {
        if (tooMany("pw|" + id)) return { error: "Too many attempts. Try again later.", status: 429 };
        if (!crypto.timingSafeEqual(hashPw(String(b.currentPassword || ""), u.salt), Buffer.from(u.hash, "hex"))) return { error: "Current password is wrong.", status: 403 };
        const other = byEmail(e); if (other && other.id !== id) return { error: "That email is already used by another account.", status: 409 };
        email = e;
      }
    }
    db.prepare("UPDATE users SET email=?, phone=? WHERE id=?").run(email, phone, id);
    return { user: pub(byId(id)) };
  }

  function deleteUser(id, password) {
    const u = byId(id); if (!u) return { error: "Not logged in.", status: 401 };
    if (tooMany("pw|" + id)) return { error: "Too many attempts. Try again later.", status: 429 };
    if (!crypto.timingSafeEqual(hashPw(String(password || ""), u.salt), Buffer.from(u.hash, "hex"))) return { error: "Password is wrong.", status: 403 };
    db.prepare("DELETE FROM users WHERE id=?").run(id); // bookings are removed with it
    return { ok: true };
  }

  // ---- booking history ----
  function seg(s) {
    const t = (v, n) => clean(v, n);
    return { airline: t(s.airline, 3), airlineName: t(s.airlineName, 60), number: t(s.number, 6), from: t(s.from, 3), to: t(s.to, 3), departs: t(s.departs, 30), arrives: t(s.arrives, 30) };
  }
  function addBooking(userId, b) {
    const ref = clean(b.ref, 12);
    if (!/^[A-Z0-9]{4,12}$/.test(ref)) return { error: "Bad reference." };
    const kind = ["flights", "hotels", "cars"].includes(b.kind) ? b.kind : "flights";
    const trip = clean(b.trip, 200); if (!trip) return { error: "Missing trip." };
    const details = Array.isArray(b.details) ? JSON.stringify(b.details.slice(0, 8).map(seg)) : null;
    const num = (v) => (Number.isFinite(+v) && +v >= 0 && +v < 1e7 ? +v : 0);
    const method = ["card", "cliq", "bank", "office"].includes(b.method) ? b.method : "card";
    const status = ["Paid", "Awaiting payment"].includes(b.status) ? b.status : "Awaiting payment";
    db.prepare("INSERT OR IGNORE INTO bookings(user_id,ref,kind,trip,details,base,fee,total,method,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
      .run(userId, ref, kind, trip, details, num(b.base), num(b.fee), num(b.total), method, status, new Date().toISOString());
    return { ok: true };
  }
  function listBookings(userId) {
    return db.prepare("SELECT * FROM bookings WHERE user_id=? ORDER BY created_at DESC LIMIT 200").all(userId).map((r) => ({
      ref: r.ref, kind: r.kind, trip: r.trip, details: r.details ? JSON.parse(r.details) : [], base: r.base, fee: r.fee, total: r.total,
      method: r.method, status: r.status, date: r.created_at,
    }));
  }

  // ================= Manager area =================
  const audit = (admin, action, target) => db.prepare("INSERT INTO audit(at,admin,action,target) VALUES(?,?,?,?)").run(new Date().toISOString(), admin, action, target || "");

  // The manager login comes from ADMIN_EMAIL and ADMIN_PASSWORD. Changing them replaces the old manager.
  function ensureAdmin(email, pw) {
    email = clean(email, 200).toLowerCase(); pw = String(pw || "");
    if (!EMAIL.test(email)) return { error: "ADMIN_EMAIL is not a valid email address." };
    if (pw.length < 12) return { error: "ADMIN_PASSWORD must be at least 12 characters." };
    db.prepare("DELETE FROM admins WHERE email<>?").run(email);
    const a = db.prepare("SELECT * FROM admins WHERE email=?").get(email);
    if (!a) {
      const salt = crypto.randomBytes(16).toString("hex");
      db.prepare("INSERT INTO admins(email,salt,hash,created_at) VALUES(?,?,?,?)").run(email, salt, hashPw(pw, salt).toString("hex"), new Date().toISOString());
    } else if (!crypto.timingSafeEqual(hashPw(pw, a.salt), Buffer.from(a.hash, "hex"))) {
      const salt = crypto.randomBytes(16).toString("hex");
      db.prepare("UPDATE admins SET salt=?, hash=? WHERE id=?").run(salt, hashPw(pw, salt).toString("hex"), a.id);
    }
    return { ok: true };
  }

  function adminLogin(b, ipKey) {
    const email = clean(b.email, 200).toLowerCase(), pw = String(b.password || "");
    if (tooMany("admin|" + ipKey + "|" + email, 5)) return { error: "Too many attempts. Try again in 15 minutes.", status: 429 };
    const a = db.prepare("SELECT * FROM admins WHERE email=?").get(email);
    const got = hashPw(pw, a ? a.salt : "0".repeat(32)), want = a ? Buffer.from(a.hash, "hex") : Buffer.alloc(64);
    if (!a || !crypto.timingSafeEqual(got, want)) return { error: "Wrong email or password.", status: 401 };
    audit(a.email, "manager login", "");
    return { admin: { email: a.email }, session: makeAdminSession(a) };
  }

  const full = (u) => ({ id: u.id, customerNo: u.customer_no, name: u.name, email: u.email, phone: u.phone || "", dob: u.dob, createdAt: u.created_at, bookings: u.bookings });
  function adminListUsers(q) {
    q = clean(q, 60);
    const like = "%" + q.replace(/[\\%_]/g, "\\$&") + "%";
    return db.prepare(`SELECT u.*, (SELECT COUNT(*) FROM bookings b WHERE b.user_id=u.id) AS bookings FROM users u
      WHERE (?='' OR u.name LIKE ? ESCAPE '\\' OR u.email LIKE ? ESCAPE '\\' OR u.customer_no LIKE ? ESCAPE '\\') ORDER BY u.created_at DESC LIMIT 200`)
      .all(q, like, like, like).map(full);
  }
  function adminGetUser(id) {
    const u = db.prepare("SELECT u.*, (SELECT COUNT(*) FROM bookings b WHERE b.user_id=u.id) AS bookings FROM users u WHERE u.id=?").get(Number(id));
    return u ? { user: full(u), bookings: listBookings(u.id) } : null;
  }
  function adminCreateUser(adminEmail, b) {
    const r = createUser(b);
    if (r.error) return r;
    audit(adminEmail, "added customer", r.row.customer_no);
    return { user: pub(r.row) };
  }
  function adminUpdateUser(adminEmail, id, b) {
    const u = byId(Number(id)); if (!u) return { error: "Customer not found.", status: 404 };
    let { name, email, phone, dob } = { name: u.name, email: u.email, phone: u.phone || "", dob: u.dob };
    const changed = [];
    if (b.name !== undefined) { name = clean(b.name, 100); if (name.length < 2) return { error: "Enter the full name." }; if (name !== u.name) changed.push("name"); }
    if (b.dob !== undefined) { dob = clean(b.dob, 10); if (!validDob(dob)) return { error: "Enter a valid date of birth." }; if (dob !== u.dob) changed.push("date of birth"); }
    if (b.phone !== undefined) { phone = clean(b.phone, 25); if (!validPhone(phone)) return { error: "Enter a valid phone number, or leave it empty." }; if (phone !== (u.phone || "")) changed.push("phone"); }
    if (b.email !== undefined) {
      email = clean(b.email, 200).toLowerCase();
      if (!EMAIL.test(email)) return { error: "Enter a valid email address." };
      const other = byEmail(email); if (other && other.id !== u.id) return { error: "That email is already used by another account.", status: 409 };
      if (email !== u.email.toLowerCase()) changed.push("email");
    }
    let salt = u.salt, hash = u.hash, ver = u.token_version || 0;
    if (b.newPassword) {
      const pw = String(b.newPassword);
      if (pw.length < 8 || pw.length > 200) return { error: "Use a password of 8 or more characters." };
      salt = crypto.randomBytes(16).toString("hex"); hash = hashPw(pw, salt).toString("hex"); ver += 1; changed.push("password");
    }
    db.prepare("UPDATE users SET name=?, email=?, phone=?, dob=?, salt=?, hash=?, token_version=? WHERE id=?").run(name, email, phone, dob, salt, hash, ver, u.id);
    if (changed.length) audit(adminEmail, "changed " + changed.join(", "), u.customer_no);
    return { user: pub(byId(u.id)) };
  }
  function adminDeleteUser(adminEmail, id) {
    const u = byId(Number(id)); if (!u) return { error: "Customer not found.", status: 404 };
    db.prepare("DELETE FROM users WHERE id=?").run(u.id);
    audit(adminEmail, "deleted customer and bookings", u.customer_no);
    return { ok: true };
  }
  function adminListBookings() {
    return db.prepare(`SELECT b.*, u.customer_no, u.name FROM bookings b JOIN users u ON u.id=b.user_id ORDER BY b.created_at DESC LIMIT 300`).all()
      .map((r) => ({ ref: r.ref, kind: r.kind, trip: r.trip, status: r.status, method: r.method, base: r.base, fee: r.fee, total: r.total, date: r.created_at, customerNo: r.customer_no, name: r.name }));
  }
  const listAudit = () => db.prepare("SELECT at, admin, action, target FROM audit ORDER BY id DESC LIMIT 100").all();

  return {
    signup, login, getUser, updateUser, deleteUser, addBooking, listBookings, readSession,
    ensureAdmin, adminLogin, readAdminSession, makeAdminSession, adminListUsers, adminGetUser, adminCreateUser, adminUpdateUser, adminDeleteUser, adminListBookings, listAudit, audit,
  };
}

// A secret for signing session cookies: from SESSION_SECRET, or made once and kept next to the database.
function loadSecret(dataDir) {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16) return process.env.SESSION_SECRET;
  fs.mkdirSync(dataDir, { recursive: true });
  const f = path.join(dataDir, "session.secret");
  if (fs.existsSync(f)) return fs.readFileSync(f, "utf8").trim();
  const s = crypto.randomBytes(32).toString("hex");
  fs.writeFileSync(f, s, { mode: 0o600 });
  return s;
}

module.exports = { createAccounts, loadSecret };
