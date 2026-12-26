require("dotenv").config();

const express = require("express");
const http = require("http");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const nodemailer = require("nodemailer");
const { Server } = require("socket.io");
const { pool, transaction, close } = require("./postgres");

const app = express();
function __gfsWrapAsync(fn) {
  if (Array.isArray(fn)) return fn.map(__gfsWrapAsync);
  if (typeof fn !== "function" || fn.constructor.name !== "AsyncFunction") return fn;
  if (fn.length === 4) return function(err,req,res,next) {
    Promise.resolve(fn.call(this,err,req,res,next)).catch(next);
  };
  return function(req,res,next) {
    Promise.resolve(fn.call(this,req,res,next)).catch(next);
  };
}
for (const method of ["get","post","put","patch","delete","options","head","all","use"]) {
  const original=app[method].bind(app);
  app[method]=(...args)=>original(...args.map(arg =>
    typeof arg === "function" || Array.isArray(arg) ? __gfsWrapAsync(arg) : arg
  ));
}
const server = http.createServer(app);
const io = new Server(server);
const onlineSockets = new Map();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("JWT_SECRET must contain at least 32 characters.");
  process.exit(1);
}

const waiting = new Map();
const active = new Map();
const randomRoomMessages = new Map();
const randomRoomReactions = new Map();

const mailer = process.env.SMTP_HOST && process.env.SMTP_USER
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: process.env.SMTP_SECURE === "true",
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
    })
  : null;

const allowedReactions = ["❤️", "🥰", "🤣", "😮", "🥺", "👍", "😡"];

function cleanEmail(v) {
  return String(v || "").trim().toLowerCase();
}

function validPassword(p) {
  return typeof p === "string" && p.length >= 8 &&
    /[A-Za-z]/.test(p) && /[0-9]/.test(p) && /[^A-Za-z0-9]/.test(p);
}

function tokenFor(user) {
  return jwt.sign({
    id: user.id,
    role: user.role,
    token_version: user.token_version || 0
  }, JWT_SECRET, { expiresIn: "7d" });
}

function strangerUser(user) {
  return {
    userId: user.user_code,
    username: user.user_code,
    country: user.country,
    online: false,
    genderVisible: false
  };
}

function selfUser(user) {
  return {
    userId: user.user_code,
    username: user.user_code,
    name: user.full_name,
    country: user.country,
    gender: user.gender
  };
}

function ageFromBirthDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return -1;
  const [y, m, d] = value.split("-").map(Number);
  const date = new Date(Date.UTC(y, m - 1, d));
  if (date.getUTCFullYear() !== y || date.getUTCMonth() !== m - 1 ||
      date.getUTCDate() !== d) return -1;
  const now = new Date();
  let age = now.getUTCFullYear() - y;
  if (now.getUTCMonth() + 1 < m ||
      (now.getUTCMonth() + 1 === m && now.getUTCDate() < d)) age--;
  return age;
}

async function logSecurityEvent(type, email, req) {
  const hash = v => crypto.createHmac("sha256", JWT_SECRET)
    .update(String(v || "")).digest("hex");
  const ipHash = req.ip ? hash(req.ip) : null;

  await pool.query(
    `INSERT INTO security_events(event_type,email_hash,ip_hash)
     VALUES($1,$2,$3)`,
    [type, email ? hash(cleanEmail(email)) : null, ipHash]
  );

  if (type === "failed_login" && ipHash) {
    const count = await pool.query(
      `SELECT COUNT(*)::int AS n FROM security_events
       WHERE event_type='failed_login' AND ip_hash=$1
       AND created_at >= CURRENT_TIMESTAMP - INTERVAL '15 minutes'`,
      [ipHash]
    );
    const alert = await pool.query(
      `SELECT 1 FROM security_events
       WHERE event_type='suspicious_login' AND ip_hash=$1
       AND created_at >= CURRENT_TIMESTAMP - INTERVAL '15 minutes'
       LIMIT 1`,
      [ipHash]
    );
    if (count.rows[0].n >= 5 && !alert.rowCount) {
      await pool.query(
        "INSERT INTO security_events(event_type,ip_hash) VALUES('suspicious_login',$1)",
        [ipHash]
      );
    }
  }
}

async function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || "").replace(/^Bearer /i, "") ||
      req.cookies?.gfs;
    if (!token) throw new Error("missing");
    req.auth = jwt.verify(token, JWT_SECRET);
    const result = await pool.query(
      "SELECT * FROM users WHERE id=$1 AND status='active'",
      [req.auth.id]
    );
    const user = result.rows[0];
    if (!user || Number(req.auth.token_version || 0) !== Number(user.token_version || 0))
      throw new Error("inactive");
    req.user = user;
    next();
  } catch {
    res.status(401).json({ error: "Please log in again." });
  }
}

function adminOnly(req, res, next) {
  if (req.user.role !== "admin")
    return res.status(403).json({ error: "Admin access only." });
  next();
}

async function getAcceptedFriend(userCode, currentId) {
  const result = await pool.query(
    `SELECT u.id,u.user_code FROM users u
     JOIN friendships f ON
       (f.user_a=$2 AND f.user_b=u.id) OR (f.user_b=$2 AND f.user_a=u.id)
     WHERE u.user_code=$1 AND u.status='active'`,
    [userCode, currentId]
  );
  return result.rows[0] || null;
}

async function sendEmailOtp(email, code) {
  if (!mailer) throw new Error("Email OTP is not configured.");
  return mailer.sendMail({
    from: process.env.SMTP_FROM,
    to: email,
    subject: "Your Global Friend Stranger verification code",
    text: `Your verification code is ${code}. It expires in 10 minutes. Do not share it.`
  });
}

async function sendPasswordResetOtp(email, code) {
  if (!mailer) throw new Error("Email service unavailable.");
  return mailer.sendMail({
    from: process.env.SMTP_FROM,
    to: email,
    subject: "Global Friend Stranger - Password Reset Code",
    text: `Your password reset code is ${code}. It expires in 5 minutes.`
  });
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api/", rateLimit({
  windowMs: 60000, limit: 100,
  standardHeaders: true, legacyHeaders: false
}));

let countryListPromise = import("@isodb/countries").then(mod => {
  return (mod.data || mod.default?.countries || []).map(c => ({
    code: c.alpha2,
    name: c.name || c.shortName || c.officialName,
    dialCode: c.tel || c.mobile || "",
    flag: c.alpha2
      ? String.fromCodePoint(...c.alpha2.toUpperCase().split("")
          .map(ch => 127397 + ch.charCodeAt(0)))
      : "🌐"
  })).filter(c => c.name).sort((a, b) => a.name.localeCompare(b.name));
}).catch(err => {
  console.error("Country dataset could not load:", err.message);
  return [];
});

app.get("/api/countries", async (_req, res) => {
  res.json({ countries: await countryListPromise });
});

const otpLimiter = rateLimit({
  windowMs: 15 * 60_000, limit: 5,
  message: { error: "Too many OTP requests. Try later." }
});

app.post("/api/auth/request-email-otp", otpLimiter, async (req, res) => {
  try {
    const email = cleanEmail(req.body.email);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return res.status(400).json({ error: "Enter a valid email." });
    const exists = await pool.query("SELECT id FROM users WHERE email=$1", [email]);
    if (exists.rowCount)
      return res.status(409).json({ error: "Email already registered." });
    if (!mailer)
      return res.status(503).json({ error: "Email OTP is not configured." });

    const code = String(crypto.randomInt(100000, 1000000));
    await sendEmailOtp(email, code);
    await pool.query("DELETE FROM otps WHERE target=$1 AND channel='email'", [email]);
    await pool.query(
      `INSERT INTO otps(target,channel,code_hash,expires_at,created_at)
       VALUES($1,'email',$2,$3,$4)`,
      [email, await bcrypt.hash(code, 10), Date.now() + 600000, Date.now()]
    );
    res.json({ ok: true, message: "Email verification code sent. It expires in 10 minutes." });
  } catch (e) {
    res.status(503).json({ error: e.message });
  }
});

const passwordResetLimiter = rateLimit({
  windowMs: 10 * 60_000, limit: 3,
  standardHeaders: true, legacyHeaders: false,
  message: { error: "Too many reset requests. Try again later." }
});

app.post("/api/auth/forgot-password", passwordResetLimiter, async (req, res) => {
  const generic = {
    ok: true,
    message: "If an account exists for this email, a reset code has been sent."
  };
  try {
    const email = cleanEmail(req.body.email);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.json(generic);
    const result = await pool.query(
      "SELECT id,status FROM users WHERE email=$1", [email]
    );
    if (result.rows[0]?.status === "active" && mailer) {
      const code = String(crypto.randomInt(100000, 1000000));
      await sendPasswordResetOtp(email, code);
      await pool.query(
        "DELETE FROM otps WHERE target=$1 AND channel='password_reset'",
        [email]
      );
      await pool.query(
        `INSERT INTO otps(target,channel,code_hash,expires_at,created_at)
         VALUES($1,'password_reset',$2,$3,$4)`,
        [email, await bcrypt.hash(code, 10), Date.now() + 300000, Date.now()]
      );
      await logSecurityEvent("password_reset_requested", email, req);
    }
    res.json(generic);
  } catch {
    res.json(generic);
  }
});

const passwordResetVerifyLimiter = rateLimit({
  windowMs: 10 * 60_000, limit: 5,
  standardHeaders: true, legacyHeaders: false,
  message: { error: "Too many reset attempts. Try again later." }
});

app.post("/api/auth/reset-password", passwordResetVerifyLimiter, async (req, res) => {
  try {
    const email = cleanEmail(req.body.email);
    const code = String(req.body.code || "").trim();
    const password = req.body.password;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        !/^\d{6}$/.test(code) || !validPassword(password)) {
      return res.status(400).json({
        error: "Enter a valid email, 6-digit code and a strong password."
      });
    }

    const otpResult = await pool.query(
      `SELECT * FROM otps WHERE target=$1 AND channel='password_reset'
       AND expires_at>$2 ORDER BY id DESC LIMIT 1`,
      [email, Date.now()]
    );
    const otp = otpResult.rows[0];
    if (!otp)
      return res.status(400).json({ error: "Reset code is invalid or expired." });

    if (!(await bcrypt.compare(code, otp.code_hash))) {
      if ((otp.attempts || 0) >= 4)
        await pool.query("DELETE FROM otps WHERE id=$1", [otp.id]);
      else
        await pool.query("UPDATE otps SET attempts=attempts+1 WHERE id=$1", [otp.id]);
      return res.status(400).json({ error: "Reset code is invalid or expired." });
    }

    const userResult = await pool.query(
      "SELECT id,status FROM users WHERE email=$1", [email]
    );
    const user = userResult.rows[0];
    if (!user || user.status !== "active")
      return res.status(400).json({ error: "Reset code is invalid or expired." });

    const hash = await bcrypt.hash(password, 12);
    await transaction(async client => {
      await client.query(
        "UPDATE users SET password_hash=$1,token_version=token_version+1 WHERE id=$2",
        [hash, user.id]
      );
      await client.query(
        "DELETE FROM otps WHERE target=$1 AND channel='password_reset'",
        [email]
      );
    });
    await logSecurityEvent("password_reset", email, req);
    res.json({ ok: true, message: "Password reset successful. Please log in." });
  } catch (e) {
    console.error("Password reset failed:", e.message);
    res.status(500).json({ error: "Password reset failed. Please try again." });
  }
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const { fullName, country, gender, birthDate, email, phone, password, emailOtp } = req.body;
    const em = cleanEmail(email);
    const ph = String(phone || "").trim();
    const age = ageFromBirthDate(birthDate);
    const countries = await countryListPromise;
    const validCountry = countries.some(c => c.name === country);

    if (!String(fullName || "").trim() || String(fullName).trim().length > 80 ||
        !validCountry || !["Male", "Female", "Third Gender"].includes(gender) ||
        age < 18 || age > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em) ||
        !/^\+[1-9]\d{7,14}$/.test(ph) || !validPassword(password)) {
      return res.status(400).json({
        error: "Check all fields. You must be 18+, and password must contain 8+ characters, a letter, number and special character."
      });
    }
    if (!emailOtp)
      return res.status(400).json({ error: "Verify your email with the OTP first." });

    const otpResult = await pool.query(
      `SELECT * FROM otps WHERE target=$1 AND channel='email'
       AND expires_at>$2 ORDER BY id DESC LIMIT 1`,
      [em, Date.now()]
    );
    const otp = otpResult.rows[0];
    if (!otp || !(await bcrypt.compare(String(emailOtp), otp.code_hash)))
      return res.status(400).json({ error: "Email OTP is invalid or expired." });

    const exists = await pool.query(
      "SELECT id FROM users WHERE email=$1 OR phone=$2", [em, ph]
    );
    if (exists.rowCount)
      return res.status(409).json({ error: "Email or phone already registered." });

    const hash = await bcrypt.hash(password, 12);
    const user = await transaction(async client => {
      const inserted = await client.query(
        `INSERT INTO users(full_name,country,gender,age,birth_date,email,phone,
          password_hash,email_verified,phone_verified)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,1,0) RETURNING id`,
        [String(fullName).trim(), country, gender, age, birthDate, em, ph, hash]
      );
      const id = inserted.rows[0].id;
      const userCode = "GFS-" + String(id).padStart(5, "0");
      await client.query("UPDATE users SET user_code=$1 WHERE id=$2", [userCode, id]);
      await client.query("DELETE FROM otps WHERE target=$1 AND channel='email'", [em]);
      const fetched = await client.query("SELECT * FROM users WHERE id=$1", [id]);
      return fetched.rows[0];
    });

    res.status(201).json({
      token: tokenFor(user), user: selfUser(user), message: "Account created."
    });
  } catch (e) {
    console.error("Registration error:", e.message);
    if (e.code === "23505")
      return res.status(409).json({ error: "Email or phone already registered." });
    res.status(500).json({ error: "Registration failed. Please try again." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const email = cleanEmail(req.body.email);
    const password = String(req.body.password || "");
    const result = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
    const user = result.rows[0];
    const passwordMatch = user ? await bcrypt.compare(password, user.password_hash) : false;

    if (!user || user.status !== "active" || !passwordMatch) {
      await logSecurityEvent("failed_login", email, req);
      return res.status(401).json({
        error: "Email or password is incorrect, or account is unavailable."
      });
    }
    if (user.role === "admin") await logSecurityEvent("admin_login", email, req);
    res.json({ token: tokenFor(user), user: selfUser(user) });
  } catch {
    res.status(500).json({ error: "Login failed. Please try again." });
  }
});

app.get("/api/me", auth, (req, res) =>
  res.json({ user: selfUser(req.user), isAdmin: req.user.role === "admin" })
);

app.get("/api/profile/me", auth, async (req, res) => {
  try {
    const u = (await pool.query(
      `SELECT user_code,full_name,country,gender,birth_date,email,phone,bio
       FROM users WHERE id=$1`, [req.user.id]
    )).rows[0];
    const count = await pool.query(
      "SELECT COUNT(*)::int AS n FROM friendships WHERE user_a=$1 OR user_b=$1",
      [req.user.id]
    );
    res.json({
      profile: {
        userId: u.user_code, name: u.full_name, country: u.country,
        gender: u.gender, birthDate: u.birth_date, email: u.email,
        phone: u.phone, bio: u.bio, friendCount: count.rows[0].n
      }
    });
  } catch {
    res.status(500).json({ error: "Could not load profile." });
  }
});

app.patch("/api/profile/bio", auth, async (req, res) => {
  const bio = String(req.body.bio || "").trim();
  if (bio.length > 300)
    return res.status(400).json({ error: "Bio must be 300 characters or less." });
  await pool.query("UPDATE users SET bio=$1 WHERE id=$2", [bio, req.user.id]);
  res.json({ ok: true, bio });
});

const gfsSearchLimiter = rateLimit({
  windowMs: 60000, limit: 15, standardHeaders: true, legacyHeaders: false,
  message: { error: "Too many searches. Try again later." }
});

app.get("/api/users/search/:userCode", auth, gfsSearchLimiter, async (req, res) => {
  try {
    const code = String(req.params.userCode || "").trim().toUpperCase();
    if (!/^GFS-[A-Z0-9]{3,12}$/.test(code))
      return res.status(400).json({ error: "Enter a valid GFS ID." });

    const result = await pool.query(
      `SELECT id,user_code,full_name,country,bio FROM users
       WHERE user_code=$1 AND role='user' AND status='active'`,
      [code]
    );
    const u = result.rows[0];
    if (!u || String(u.id) === String(req.user.id))
      return res.status(404).json({ error: "User not found." });

    const blocked = await pool.query(
      `SELECT 1 FROM blocks WHERE
       (blocker_id=$1 AND blocked_id=$2) OR
       (blocker_id=$2 AND blocked_id=$1)`,
      [req.user.id, u.id]
    );
    if (blocked.rowCount)
      return res.status(404).json({ error: "User not found." });

    const a = Math.min(Number(req.user.id), Number(u.id));
    const b = Math.max(Number(req.user.id), Number(u.id));
    const friends = await pool.query(
      "SELECT 1 FROM friendships WHERE user_a=$1 AND user_b=$2", [a, b]
    );
    res.json({
      user: friends.rowCount
        ? { userId: u.user_code, country: u.country, name: u.full_name, bio: u.bio, isFriend: true }
        : { userId: u.user_code, country: u.country, isFriend: false }
    });
  } catch {
    res.status(500).json({ error: "Search failed." });
  }
});

async function compatible(a, b) {
  if (String(a.user.id) === String(b.user.id)) return false;
  if (a.country !== "All Countries" && a.country !== b.user.country) return false;
  if (b.country !== "All Countries" && b.country !== a.user.country) return false;
  const blocked = await pool.query(
    `SELECT 1 FROM blocks WHERE
     (blocker_id=$1 AND blocked_id=$2) OR
     (blocker_id=$2 AND blocked_id=$1)`,
    [a.user.id, b.user.id]
  );
  return !blocked.rowCount;
}

function closeRoom(userId, message) {
  const session = active.get(String(userId)) || active.get(Number(userId));
  if (!session) return;
  io.to(session.room).emit("chat-ended", { message });
  randomRoomMessages.delete(session.room);
  randomRoomReactions.delete(session.room);
  for (const [id, value] of active)
    if (value.room === session.room) active.delete(id);
}

async function matchEntry(socket, country = "All Countries") {
  waiting.delete(String(socket.user.id));
  const entry = { socketId: socket.id, user: socket.user, country };
  let match = null;
  for (const candidate of waiting.values()) {
    if (await compatible(entry, candidate)) {
      match = candidate;
      break;
    }
  }
  if (!match) {
    waiting.set(String(socket.user.id), entry);
    socket.emit("waiting", { message: "Looking for a friend around the world…" });
    return;
  }

  waiting.delete(String(match.user.id));
  const room = "room-" + crypto.randomUUID();
  randomRoomMessages.set(room, []);
  randomRoomReactions.set(room, new Map());
  active.set(String(socket.user.id), { room, peer: match.user.id });
  active.set(String(match.user.id), { room, peer: socket.user.id });
  const peerSocket = io.sockets.sockets.get(match.socketId);
  socket.join(room);
  peerSocket?.join(room);
  socket.emit("matched", { room, peer: strangerUser(match.user) });
  peerSocket?.emit("matched", { room, peer: strangerUser(socket.user) });
}

io.use(async (socket, next) => {
  try {
    const p = jwt.verify(socket.handshake.auth?.token, JWT_SECRET);
    const result = await pool.query(
      "SELECT * FROM users WHERE id=$1 AND status='active'", [p.id]
    );
    if (!result.rows[0]) throw new Error("inactive");
    if (Number(p.token_version || 0) !== Number(result.rows[0].token_version || 0))
      throw new Error("invalid token");
    socket.user = result.rows[0];
    next();
  } catch {
    next(new Error("Unauthorized"));
  }
});

io.on("connection", socket => {
  const uid = String(socket.user.id);
  let ids = onlineSockets.get(uid);
  if (!ids) onlineSockets.set(uid, ids = new Set());
  ids.add(socket.id);

  socket.on("join-random", ({ country = "All Countries" } = {}) => {
    matchEntry(socket, country).catch(() => socket.emit("chat-error", { error: "Matching failed." }));
  });

  socket.on("stranger-message", ({ text, replyToId = null } = {}) => {
    const session = active.get(uid);
    if (!session || typeof text !== "string" || !text.trim() || text.length > 2000) return;
    const messages = randomRoomMessages.get(session.room);
    if (!messages) return;
    let replyTo = null;
    if (replyToId) {
      const target = messages.find(m => m.id === replyToId);
      if (!target) return;
      replyTo = { id: target.id, from: target.from, text: target.text };
    }
    const message = {
      id: crypto.randomUUID(), from: socket.user.user_code,
      text: text.trim(), at: new Date().toISOString(), replyTo
    };
    messages.push(message);
    socket.emit("stranger-message-sent", message);
    socket.to(session.room).emit("stranger-message", message);
  });

  socket.on("stranger-reaction", ({ messageId, emoji } = {}) => {
    const session = active.get(uid);
    if (!session || !allowedReactions.includes(emoji)) return;
    const messages = randomRoomMessages.get(session.room) || [];
    if (!messages.some(m => m.id === messageId)) return;
    const reactions = randomRoomReactions.get(session.room);
    if (!reactions) return;
    let byMessage = reactions.get(messageId);
    if (!byMessage) reactions.set(messageId, byMessage = new Map());
    byMessage.set(socket.user.user_code, emoji);
    io.to(session.room).emit("stranger-reaction", {
      messageId, emoji, from: socket.user.user_code
    });
  });

  socket.on("next-stranger", ({ country = "All Countries" } = {}) => {
    closeRoom(uid, "Your chat partner moved to the next person.");
    waiting.delete(uid);
    matchEntry(socket, country).catch(() => {});
  });

  socket.on("end-chat", () => {
    closeRoom(uid, "Chat ended.");
    waiting.delete(uid);
  });

  socket.on("disconnect", () => {
    waiting.delete(uid);
    closeRoom(uid, "Your chat partner disconnected.");
    const sockets = onlineSockets.get(uid);
    if (sockets) {
      sockets.delete(socket.id);
      if (!sockets.size) {
        onlineSockets.delete(uid);
        pool.query("UPDATE users SET last_seen=$1 WHERE id=$2",
          [new Date().toISOString(), socket.user.id]).catch(() => {});
      }
    }
  });
});

app.post("/api/friends/request", auth, async (req, res) => {
  try {
    const target = (await pool.query(
      "SELECT id FROM users WHERE user_code=$1 AND status='active'",
      [req.body.userId]
    )).rows[0];
    if (!target || String(target.id) === String(req.user.id))
      return res.status(404).json({ error: "User not found." });
    await pool.query(
      "INSERT INTO friend_requests(sender_id,receiver_id) VALUES($1,$2)",
      [req.user.id, target.id]
    );
    res.json({ ok: true });
  } catch (e) {
    if (e.code === "23505")
      return res.status(409).json({ error: "Request already exists." });
    res.status(500).json({ error: "Could not send request." });
  }
});

app.get("/api/friends/status/:userId", auth, async (req, res) => {
  const target = (await pool.query(
    "SELECT id FROM users WHERE user_code=$1 AND status='active'",
    [req.params.userId]
  )).rows[0];
  if (!target || String(target.id) === String(req.user.id))
    return res.status(404).json({ error: "User not found." });
  const a = Math.min(Number(req.user.id), Number(target.id));
  const b = Math.max(Number(req.user.id), Number(target.id));
  if ((await pool.query(
    "SELECT 1 FROM friendships WHERE user_a=$1 AND user_b=$2", [a, b]
  )).rowCount) return res.json({ status: "friends" });

  const outgoing = await pool.query(
    "SELECT id FROM friend_requests WHERE sender_id=$1 AND receiver_id=$2 AND status='pending'",
    [req.user.id, target.id]
  );
  if (outgoing.rowCount)
    return res.json({ status: "pending", requestId: outgoing.rows[0].id });
  const incoming = await pool.query(
    "SELECT id FROM friend_requests WHERE sender_id=$1 AND receiver_id=$2 AND status='pending'",
    [target.id, req.user.id]
  );
  if (incoming.rowCount)
    return res.json({ status: "incoming", requestId: incoming.rows[0].id });
  res.json({ status: "none" });
});

app.delete("/api/friends/request/:userId", auth, async (req, res) => {
  const target = (await pool.query(
    "SELECT id FROM users WHERE user_code=$1", [req.params.userId]
  )).rows[0];
  if (!target) return res.status(404).json({ error: "User not found." });
  const result = await pool.query(
    `DELETE FROM friend_requests WHERE sender_id=$1 AND receiver_id=$2
     AND status='pending'`,
    [req.user.id, target.id]
  );
  res.json({ ok: true, cancelled: result.rowCount > 0 });
});

app.get("/api/friends/requests", auth, async (req, res) => {
  const rows = await pool.query(
    `SELECT fr.id,u.user_code,u.country FROM friend_requests fr
     JOIN users u ON u.id=fr.sender_id
     WHERE fr.receiver_id=$1 AND fr.status='pending'`,
    [req.user.id]
  );
  res.json({ requests: rows.rows });
});

app.post("/api/friends/respond", auth, async (req, res) => {
  const id = Number(req.body.requestId);
  const action = req.body.action;
  if (!["accept", "reject"].includes(action))
    return res.status(400).json({ error: "Invalid action." });
  try {
    await transaction(async client => {
      const r = await client.query(
        `SELECT * FROM friend_requests WHERE id=$1 AND receiver_id=$2
         AND status='pending' FOR UPDATE`,
        [id, req.user.id]
      );
      if (!r.rowCount) {
        const error = new Error("NOT_FOUND");
        throw error;
      }
      const request = r.rows[0];
      await client.query(
        "UPDATE friend_requests SET status=$1 WHERE id=$2",
        [action === "accept" ? "accepted" : "rejected", id]
      );
      if (action === "accept") {
        await client.query(
          `INSERT INTO friendships(user_a,user_b) VALUES($1,$2)
           ON CONFLICT DO NOTHING`,
          [Math.min(Number(request.sender_id), Number(request.receiver_id)),
           Math.max(Number(request.sender_id), Number(request.receiver_id))]
        );
      }
    });
    res.json({ ok: true });
  } catch (e) {
    if (e.message === "NOT_FOUND")
      return res.status(404).json({ error: "Request not found." });
    res.status(500).json({ error: "Could not respond to request." });
  }
});

app.get("/api/friends", auth, async (req, res) => {
  const result = await pool.query(
    `SELECT u.id,u.user_code,u.full_name,u.country,u.bio,n.nickname
     FROM friendships f
     JOIN users u ON u.id=CASE WHEN f.user_a=$1 THEN f.user_b ELSE f.user_a END
     LEFT JOIN friend_nicknames n ON n.owner_id=$1 AND n.friend_id=u.id
     WHERE f.user_a=$1 OR f.user_b=$1`,
    [req.user.id]
  );
  res.json({
    friends: result.rows.map(u => ({
      userId: u.user_code, username: u.user_code, name: u.full_name,
      country: u.country, bio: u.bio, nickname: u.nickname || ""
    }))
  });
});

app.post("/api/friends/nickname", auth, async (req, res) => {
  const userId = String(req.body.userId || "").trim();
  const nickname = String(req.body.nickname || "").trim();
  const friend = (await pool.query(
    "SELECT id FROM users WHERE user_code=$1 AND status='active'", [userId]
  )).rows[0];
  if (!friend || String(friend.id) === String(req.user.id))
    return res.status(404).json({ error: "Friend not found." });
  const a = Math.min(Number(req.user.id), Number(friend.id));
  const b = Math.max(Number(req.user.id), Number(friend.id));
  const friendship = await pool.query(
    "SELECT 1 FROM friendships WHERE user_a=$1 AND user_b=$2", [a, b]
  );
  if (!friendship.rowCount)
    return res.status(403).json({ error: "You must be friends first." });
  if (!nickname || nickname.length > 30)
    return res.status(400).json({ error: "Nickname must be 1 to 30 characters." });
  await pool.query(
    `INSERT INTO friend_nicknames(owner_id,friend_id,nickname)
     VALUES($1,$2,$3)
     ON CONFLICT(owner_id,friend_id) DO UPDATE
     SET nickname=EXCLUDED.nickname,updated_at=CURRENT_TIMESTAMP`,
    [req.user.id, friend.id, nickname]
  );
  res.json({ ok: true });
});

app.delete("/api/friends/nickname/:userId", auth, async (req, res) => {
  const friend = (await pool.query(
    "SELECT id FROM users WHERE user_code=$1", [req.params.userId]
  )).rows[0];
  if (!friend) return res.status(404).json({ error: "Friend not found." });
  await pool.query(
    "DELETE FROM friend_nicknames WHERE owner_id=$1 AND friend_id=$2",
    [req.user.id, friend.id]
  );
  res.json({ ok: true });
});

app.post("/api/block", auth, async (req, res) => {
  const u = (await pool.query(
    "SELECT id FROM users WHERE user_code=$1", [req.body.userId]
  )).rows[0];
  if (!u || String(u.id) === String(req.user.id))
    return res.status(400).json({ error: "Invalid user." });
  await pool.query(
    `INSERT INTO blocks(blocker_id,blocked_id) VALUES($1,$2)
     ON CONFLICT DO NOTHING`,
    [req.user.id, u.id]
  );
  res.json({ ok: true });
});

app.post("/api/report", auth, async (req, res) => {
  const u = (await pool.query(
    "SELECT id FROM users WHERE user_code=$1", [req.body.userId]
  )).rows[0];
  const excerpt = String(req.body.messageExcerpt || "").trim().slice(0, 1000);
  const reason = String(req.body.reason || "Other").slice(0, 80);
  if (!u || !excerpt)
    return res.status(400).json({ error: "Select a message and a user to report." });
  await pool.query(
    `INSERT INTO reports(reporter_id,reported_user_id,message_excerpt,reason)
     VALUES($1,$2,$3,$4)`,
    [req.user.id, u.id, excerpt, reason]
  );
  res.json({ ok: true, message: "Report submitted." });
});

app.get("/api/admin/reports", auth, adminOnly, async (_req, res) => {
  const rows = await pool.query(
    `SELECT r.id,r.message_excerpt,r.reason,r.status,r.created_at,
     a.user_code AS reporter,b.user_code AS reported
     FROM reports r JOIN users a ON a.id=r.reporter_id
     JOIN users b ON b.id=r.reported_user_id
     ORDER BY r.id DESC LIMIT 100`
  );
  res.json({ reports: rows.rows });
});

app.post("/api/admin/users/:id/status", auth, adminOnly, async (req, res) => {
  const id = Number(req.params.id);
  const status = req.body.status;
  if (!["active", "suspended", "banned"].includes(status))
    return res.status(400).json({ error: "Invalid status." });
  if (String(id) === String(req.user.id))
    return res.status(400).json({ error: "Cannot change your own status." });
  await transaction(async client => {
    await client.query(
      "UPDATE users SET status=$1 WHERE id=$2 AND role='user'", [status, id]
    );
    await client.query(
      "INSERT INTO admin_audit(admin_id,target_user_id,action) VALUES($1,$2,$3)",
      [req.user.id, id, "status:" + status]
    );
  });
  res.json({ ok: true });
});

app.get("/api/admin/stats", auth, adminOnly, async (_req, res) => {
  const [users, reports, onlineRoles] = await Promise.all([
    pool.query("SELECT COUNT(*)::int AS n FROM users WHERE role='user'"),
    pool.query("SELECT COUNT(*)::int AS n FROM reports WHERE status='open'"),
    pool.query("SELECT id FROM users WHERE role='user'")
  ]);
  const onlineIds = new Set(onlineRoles.rows.map(u => String(u.id)));
  const onlineUsers = [...onlineSockets.keys()].filter(id => onlineIds.has(id)).length;
  res.json({
    totalUsers: users.rows[0].n,
    onlineUsers,
    openReports: reports.rows[0].n
  });
});

app.post("/api/friends/:userId/messages/:messageId/reaction", auth, async (req, res) => {
  const friend = await getAcceptedFriend(req.params.userId, req.user.id);
  if (!friend) return res.status(403).json({ error: "You must be friends first." });
  const messageId = Number(req.params.messageId);
  const exists = await pool.query(
    `SELECT 1 FROM friend_messages WHERE id=$1 AND
     ((sender_id=$2 AND receiver_id=$3) OR (sender_id=$3 AND receiver_id=$2))`,
    [messageId, req.user.id, friend.id]
  );
  if (!exists.rowCount)
    return res.status(404).json({ error: "Message not found." });

  const emoji = req.body.emoji;
  if (emoji === null || emoji === "") {
    await pool.query(
      "DELETE FROM friend_message_reactions WHERE message_id=$1 AND user_id=$2",
      [messageId, req.user.id]
    );
    return res.json({ ok: true });
  }
  if (!allowedReactions.includes(emoji))
    return res.status(400).json({ error: "Invalid reaction." });

  await pool.query(
    `INSERT INTO friend_message_reactions(message_id,user_id,emoji)
     VALUES($1,$2,$3) ON CONFLICT(message_id,user_id) DO UPDATE
     SET emoji=EXCLUDED.emoji,created_at=CURRENT_TIMESTAMP`,
    [messageId, req.user.id, emoji]
  );
  res.json({ ok: true, emoji });
});

app.get("/api/friends/:userId/messages", auth, async (req, res) => {
  const friend = await getAcceptedFriend(req.params.userId, req.user.id);
  if (!friend) return res.status(403).json({ error: "You must be friends first." });

  const [messages, reactions] = await Promise.all([
    pool.query(
      `SELECT fm.id,fm.sender_id,fm.receiver_id,fm.body,fm.created_at,
       fm.reply_to,u.user_code,ru.user_code AS reply_user_code,rm.body AS reply_body
       FROM friend_messages fm JOIN users u ON u.id=fm.sender_id
       LEFT JOIN friend_messages rm ON rm.id=fm.reply_to
       LEFT JOIN users ru ON ru.id=rm.sender_id
       WHERE (fm.sender_id=$1 AND fm.receiver_id=$2)
       OR (fm.sender_id=$2 AND fm.receiver_id=$1)
       ORDER BY fm.id DESC LIMIT 100`,
      [req.user.id, friend.id]
    ),
    pool.query(
      `SELECT r.message_id,r.emoji,r.user_id FROM friend_message_reactions r
       JOIN friend_messages m ON m.id=r.message_id
       WHERE (m.sender_id=$1 AND m.receiver_id=$2)
       OR (m.sender_id=$2 AND m.receiver_id=$1)`,
      [req.user.id, friend.id]
    )
  ]);

  const grouped = {};
  for (const r of reactions.rows) (grouped[r.message_id] ||= []).push(r);

  res.json({
    messages: messages.rows.reverse().map(m => ({
      id: m.id, userId: m.user_code, body: m.body,
      createdAt: m.created_at, mine: String(m.sender_id) === String(req.user.id),
      replyTo: m.reply_to ? {
        id: m.reply_to, userId: m.reply_user_code, body: m.reply_body
      } : null,
      reactions: (grouped[m.id] || []).reduce((out, r) => {
        let x = out.find(v => v.emoji === r.emoji);
        if (!x) {
          x = { emoji: r.emoji, count: 0, mine: false };
          out.push(x);
        }
        x.count++;
        if (String(r.user_id) === String(req.user.id)) x.mine = true;
        return out;
      }, [])
    }))
  });
});

app.post("/api/friends/:userId/messages", auth, async (req, res) => {
  const friend = await getAcceptedFriend(req.params.userId, req.user.id);
  if (!friend) return res.status(403).json({ error: "You must be friends first." });
  const body = String(req.body.body || "").trim();
  if (!body || body.length > 2000)
    return res.status(400).json({ error: "Message must be 1 to 2000 characters." });

  let replyTo = null;
  if (req.body.replyToId !== undefined && req.body.replyToId !== null) {
    replyTo = Number(req.body.replyToId);
    if (!Number.isSafeInteger(replyTo) || replyTo < 1)
      return res.status(400).json({ error: "Invalid reply message." });
    const target = await pool.query(
      `SELECT id FROM friend_messages WHERE id=$1 AND
       ((sender_id=$2 AND receiver_id=$3) OR (sender_id=$3 AND receiver_id=$2))`,
      [replyTo, req.user.id, friend.id]
    );
    if (!target.rowCount)
      return res.status(400).json({ error: "Reply message not found in this chat." });
  }

  const result = await pool.query(
    `INSERT INTO friend_messages(sender_id,receiver_id,body,reply_to)
     VALUES($1,$2,$3,$4) RETURNING id,body,created_at`,
    [req.user.id, friend.id, body, replyTo]
  );
  const message = result.rows[0];
  res.status(201).json({
    message: {
      id: message.id, body: message.body, createdAt: message.created_at,
      mine: true, replyToId: replyTo
    }
  });
});

app.get("/api/admin/monitoring", auth, adminOnly, async (_req, res) => {
  const result = await pool.query(
    `SELECT id,user_code,full_name,country,last_seen FROM users
     WHERE role='user' AND status='active' ORDER BY id DESC LIMIT 500`
  );
  const users = result.rows.map(u => ({
    user_code: u.user_code, full_name: u.full_name, country: u.country,
    status: onlineSockets.has(String(u.id)) ? "online" : "offline",
    last_seen: u.last_seen
  }));
  const online = users.filter(u => u.status === "online");
  const countries = {};
  online.forEach(u => countries[u.country] = (countries[u.country] || 0) + 1);
  res.json({
    onlineUsers: online.length,
    users,
    countries: Object.entries(countries)
      .map(([country, count]) => ({ country, count }))
      .sort((a, b) => b.count - a.count)
  });
});

app.get("/api/admin/users", auth, adminOnly, async (_req, res) => {
  const result = await pool.query(
    `SELECT id,user_code,full_name,country,gender,age,email,phone,status,created_at
     FROM users WHERE role='user' ORDER BY id DESC LIMIT 500`
  );
  res.json({ users: result.rows });
});

app.get("/api/admin/settings", auth, adminOnly, async (_req, res) => {
  const result = await pool.query(
    "SELECT setting_value FROM app_settings WHERE setting_key='ads_enabled'"
  );
  res.json({ adsEnabled: result.rows[0]?.setting_value === "1" });
});

app.post("/api/admin/settings/ads", auth, adminOnly, async (req, res) => {
  if (typeof req.body.enabled !== "boolean")
    return res.status(400).json({ error: "Invalid advertisement setting." });
  const value = req.body.enabled ? "1" : "0";
  await transaction(async client => {
    await client.query(
      `INSERT INTO app_settings(setting_key,setting_value) VALUES('ads_enabled',$1)
       ON CONFLICT(setting_key) DO UPDATE SET setting_value=EXCLUDED.setting_value`,
      [value]
    );
    await client.query(
      "INSERT INTO admin_audit(admin_id,target_user_id,action) VALUES($1,NULL,$2)",
      [req.user.id, "ads:" + value]
    );
  });
  res.json({ ok: true, adsEnabled: req.body.enabled });
});

app.get("/api/admin/security", auth, adminOnly, async (_req, res) => {
  const [events, summary] = await Promise.all([
    pool.query("SELECT id,event_type,created_at FROM security_events ORDER BY id DESC LIMIT 100"),
    pool.query("SELECT event_type,COUNT(*)::int AS count FROM security_events GROUP BY event_type")
  ]);
  res.json({ events: events.rows, summary: summary.rows });
});

app.get("/api/admin/activity", auth, adminOnly, async (_req, res) => {
  const result = await pool.query(
    "SELECT id,action,target_user_id,created_at FROM admin_audit ORDER BY id DESC LIMIT 100"
  );
  res.json({ activity: result.rows });
});

app.get("*", (_req, res) =>
  res.sendFile(path.join(__dirname, "public", "index.html"))
);

async function start() {
  await pool.query("SELECT 1");
  await pool.query(
    `INSERT INTO app_settings(setting_key,setting_value)
     VALUES('ads_enabled','0') ON CONFLICT(setting_key) DO NOTHING`
  );

  const adminCount = await pool.query(
    "SELECT COUNT(*)::int AS n FROM users WHERE role='admin'"
  );
  if (!adminCount.rows[0].n && process.env.ADMIN_EMAIL &&
      process.env.ADMIN_PASSWORD &&
      !process.env.ADMIN_PASSWORD.startsWith("replace-")) {
    const adminHash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
    await pool.query(
      `INSERT INTO users(user_code,full_name,country,gender,age,birth_date,
       email,phone,password_hash,email_verified,phone_verified,role)
       VALUES('GFS-ADMIN','Administrator','Bangladesh','Male',30,NULL,
       $1,'ADMIN',$2,1,0,'admin') ON CONFLICT DO NOTHING`,
      [cleanEmail(process.env.ADMIN_EMAIL), adminHash]
    );
    console.log("Initial admin bootstrap checked.");
  }

  server.listen(PORT, () =>
    console.log(`Global Friend Stranger PostgreSQL server running on port ${PORT}`)
  );
}

start().catch(async err => {
  console.error("PostgreSQL startup failed:", err.message);
  await close().catch(() => {});
  process.exit(1);
});

process.on("SIGTERM", async () => {
  server.close();
  await close();
  process.exit(0);
});
process.on("SIGINT", async () => {
  server.close();
  await close();
  process.exit(0);
});
