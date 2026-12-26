require("dotenv").config();
const express = require("express");
const http = require("http");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { DatabaseSync } = require("node:sqlite");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const nodemailer = require("nodemailer");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const onlineSockets = new Map();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("Set JWT_SECRET to a random secret of at least 32 characters.");
  process.exit(1);
}
const dbPath = process.env.DB_FILE || "./data/global-friend-stranger.sqlite";
fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
const db = new DatabaseSync(dbPath);
db.exec("PRAGMA journal_mode = WAL;");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_code TEXT UNIQUE, full_name TEXT NOT NULL,
 country TEXT NOT NULL, gender TEXT NOT NULL CHECK(gender IN ('Male','Female','Third Gender')),
 age INTEGER NOT NULL CHECK(age >= 18), birth_date TEXT, email TEXT UNIQUE NOT NULL, phone TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, email_verified INTEGER DEFAULT 0, phone_verified INTEGER DEFAULT 0,
 role TEXT DEFAULT 'user', status TEXT DEFAULT 'active', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS otps (
 id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, channel TEXT NOT NULL,
 code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER DEFAULT 0,
 created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS friend_requests (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sender_id INTEGER NOT NULL, receiver_id INTEGER NOT NULL,
 status TEXT DEFAULT 'pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(sender_id, receiver_id)
);
CREATE TABLE IF NOT EXISTS friendships (
 user_a INTEGER NOT NULL, user_b INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(user_a,user_b)
);
CREATE TABLE IF NOT EXISTS blocks (
 blocker_id INTEGER NOT NULL, blocked_id INTEGER NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(blocker_id,blocked_id)
);
CREATE TABLE IF NOT EXISTS reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT, reporter_id INTEGER NOT NULL, reported_user_id INTEGER NOT NULL,
 message_excerpt TEXT NOT NULL, reason TEXT NOT NULL, status TEXT DEFAULT 'open',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS admin_audit (
 id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER NOT NULL, target_user_id INTEGER,
 action TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS friend_nicknames (
 owner_id INTEGER NOT NULL,
 friend_id INTEGER NOT NULL,
 nickname TEXT NOT NULL,
 updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(owner_id,friend_id)
);
CREATE TABLE IF NOT EXISTS friend_messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sender_id INTEGER NOT NULL, receiver_id INTEGER NOT NULL,
 body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);
db.exec(`CREATE TABLE IF NOT EXISTS security_events (id INTEGER PRIMARY KEY AUTOINCREMENT,event_type TEXT NOT NULL,email_hash TEXT,ip_hash TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);`);
function logSecurityEvent(type,email,req) {
 const hash=v=>crypto.createHmac("sha256",JWT_SECRET).update(String(v||"")).digest("hex");
 const ipHash=req.ip?hash(req.ip):null;
 db.prepare("INSERT INTO security_events(event_type,email_hash,ip_hash) VALUES(?,?,?)").run(type,email?hash(cleanEmail(email)):null,ipHash);
 if(type==="failed_login" && ipHash) {
  const count=db.prepare("SELECT COUNT(*) AS n FROM security_events WHERE event_type=? AND ip_hash=? AND created_at>=datetime(?,?)").get("failed_login",ipHash,"now","-15 minutes").n;
  const alert=db.prepare("SELECT 1 FROM security_events WHERE event_type=? AND ip_hash=? AND created_at>=datetime(?,?) LIMIT 1").get("suspicious_login",ipHash,"now","-15 minutes");
  if(count>=5 && !alert) db.prepare("INSERT INTO security_events(event_type,ip_hash) VALUES(?,?)").run("suspicious_login",ipHash);
 }
}
// Safe additive migration for an existing Starter Project database.
const userColumns = db.prepare("PRAGMA table_info(users)").all().map(c => c.name);
if (!userColumns.includes("birth_date")) db.exec("ALTER TABLE users ADD COLUMN birth_date TEXT");
if (!userColumns.includes("last_seen")) db.exec("ALTER TABLE users ADD COLUMN last_seen TEXT");
if (!userColumns.includes("token_version")) db.exec("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0");
if (!userColumns.includes("bio")) db.exec("ALTER TABLE users ADD COLUMN bio TEXT NOT NULL DEFAULT ''");
const existingAdminCount = db.prepare("SELECT COUNT(*) n FROM users WHERE role='admin'").get().n;
if (!existingAdminCount && process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD && !process.env.ADMIN_PASSWORD.startsWith("replace-")) {
  const adminHash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare(`INSERT INTO users(user_code,full_name,country,gender,age,birth_date,email,phone,password_hash,email_verified,phone_verified,role)
    VALUES('GFS-ADMIN','Administrator','Bangladesh','Male',30,NULL,?,'ADMIN',?,1,0,'admin')`)
    .run(String(process.env.ADMIN_EMAIL).trim().toLowerCase(), adminHash);
  console.log("Initial Global Friend Stranger admin created.");
}

const mailer = (process.env.SMTP_HOST && process.env.SMTP_USER) ? nodemailer.createTransport({
  host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587),
  secure: process.env.SMTP_SECURE === "true",
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
}) : null;
let countryListPromise = import("@isodb/countries").then(mod => {
  const rows = (mod.data || mod.default?.countries || []).map(c => ({
    code: c.alpha2, name: c.name || c.shortName || c.officialName,
    dialCode: c.tel || c.mobile || "", flag: c.alpha2 ? String.fromCodePoint(...c.alpha2.toUpperCase().split("").map(ch => 127397 + ch.charCodeAt(0))) : "🌐"
  })).filter(c => c.name).sort((a,b) => a.name.localeCompare(b.name));
  return rows;
}).catch(err => {
  console.error("Country dataset could not load:", err.message);
  return [];
});

function cleanEmail(v) { return String(v || "").trim().toLowerCase(); }
function validPassword(password) { return typeof password==="string" && password.length>=8 && /[A-Za-z]/.test(password) && /[0-9]/.test(password) && /[^A-Za-z0-9]/.test(password); }
function tokenFor(user) { return jwt.sign({ id:user.id, role:user.role, token_version:user.token_version || 0 }, JWT_SECRET, { expiresIn:"7d" }); }
function strangerUser(user) {
  return { userId:user.user_code, username:user.user_code, country:user.country,
    online:false, genderVisible:false };
}
function selfUser(user) {
  return { userId:user.user_code, username:user.user_code, name:user.full_name,
    country:user.country, gender:user.gender };
}
function ageFromBirthDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return -1;
  const [y,m,d] = value.split("-").map(Number);
  const date = new Date(Date.UTC(y,m-1,d));
  if (date.getUTCFullYear() !== y || date.getUTCMonth() !== m-1 || date.getUTCDate() !== d) return -1;
  const now = new Date();
  let age = now.getUTCFullYear() - y;
  const birthdayPassed = (now.getUTCMonth()+1 > m) || ((now.getUTCMonth()+1 === m) && now.getUTCDate() >= d);
  if (!birthdayPassed) age--;
  return age;
}
function auth(req,res,next) {
  const token = (req.headers.authorization || "").replace(/^Bearer /i,"") || req.cookies?.gfs;
  try {
    if (!token) throw new Error("missing");
    req.auth = jwt.verify(token, JWT_SECRET);
    const user = db.prepare("SELECT * FROM users WHERE id=? AND status='active'").get(req.auth.id);
    if (!user || (req.auth.token_version || 0) !== (user.token_version || 0)) throw new Error("inactive");
    req.user = user; next();
  } catch { res.status(401).json({ error:"Please log in again." }); }
}
function adminOnly(req,res,next) {
  if (req.user.role !== "admin") return res.status(403).json({error:"Admin access only."});
  next();
}
function sendEmailOtp(email, code) {
  if (!mailer) throw new Error("Email OTP is not configured. Add SMTP settings in .env.");
  return mailer.sendMail({ from:process.env.SMTP_FROM, to:email,
    subject:"Your Global Friend Stranger verification code",
    text:`Your Global Friend Stranger verification code is ${code}. It expires in 10 minutes. Do not share it.` });
}

function sendPasswordResetOtp(email, code) {
  if (!mailer) throw new Error("Email service unavailable.");
  return mailer.sendMail({ from:process.env.SMTP_FROM, to:email, subject:"Global Friend Stranger - Password Reset Code", text:`Your password reset code is ${code}. It expires in 5 minutes. Do not share this code with anyone.` });
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api/", rateLimit({ windowMs:60_000, limit:100, standardHeaders:true, legacyHeaders:false }));
app.get("/api/countries", async (_req,res) => res.json({countries:await countryListPromise}));
const otpLimiter = rateLimit({windowMs:15*60_000,limit:5,message:{error:"Too many OTP requests. Try later."}});
app.post("/api/auth/request-email-otp", otpLimiter, async (req,res) => {
  try {
    const email=cleanEmail(req.body.email);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:"Enter a valid email."});
    if (db.prepare("SELECT id FROM users WHERE email=?").get(email)) return res.status(409).json({error:"Email already registered."});
    if (!mailer) return res.status(503).json({error:"Email OTP is not configured. Check SMTP settings in .env."});
    const code=String(crypto.randomInt(100000,1000000));
    await sendEmailOtp(email,code);
    db.prepare("DELETE FROM otps WHERE target=? AND channel='email'").run(email);
    db.prepare("INSERT INTO otps(target,channel,code_hash,expires_at,created_at) VALUES(?,?,?,?,?)")
      .run(email,"email",bcrypt.hashSync(code,10),Date.now()+600000,Date.now());
    res.json({ok:true,message:"Email verification code sent. It expires in 10 minutes."});
  } catch(e) { res.status(503).json({error:e.message}); }
});
const passwordResetLimiter = rateLimit({windowMs:10*60_000,limit:3,standardHeaders:true,legacyHeaders:false,message:{error:"Too many reset requests. Try again later."}});
app.post("/api/auth/forgot-password", passwordResetLimiter, async (req,res) => {
  const generic={ok:true,message:"If an account exists for this email, a reset code has been sent."};
  try {
    const email=cleanEmail(req.body.email);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.json(generic);
    const user=db.prepare("SELECT id,email,status FROM users WHERE email=?").get(email);
    if (user && user.status==="active" && mailer) {
      const code=String(crypto.randomInt(100000,1000000));
      await sendPasswordResetOtp(email,code);
      db.prepare("DELETE FROM otps WHERE target=? AND channel=?").run(email,"password_reset");
      db.prepare("INSERT INTO otps(target,channel,code_hash,expires_at,created_at) VALUES(?,?,?,?,?)").run(email,"password_reset",bcrypt.hashSync(code,10),Date.now()+300000,Date.now());
      logSecurityEvent("password_reset_requested",email,req);
    }
    return res.json(generic);
  } catch(e) {
    console.error("Password reset request failed.");
    return res.json(generic);
  }
});
const passwordResetVerifyLimiter = rateLimit({windowMs:10*60_000,limit:5,standardHeaders:true,legacyHeaders:false,message:{error:"Too many reset attempts. Try again later."}});
app.post("/api/auth/reset-password", passwordResetVerifyLimiter, async (req,res) => {
  try {
    const email=cleanEmail(req.body.email);
    const code=String(req.body.code||"").trim();
    const password=req.body.password;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(code) || !validPassword(password)) {
      return res.status(400).json({error:"Enter a valid email, 6-digit code and password with 8+ characters, a letter, number and special character."});
    }
    const otp=db.prepare("SELECT * FROM otps WHERE target=? AND channel=? AND expires_at>? ORDER BY id DESC LIMIT 1").get(email,"password_reset",Date.now());
    if (!otp) return res.status(400).json({error:"Reset code is invalid or expired."});
    if (!(await bcrypt.compare(code,otp.code_hash))) {
      if ((otp.attempts||0)>=4) db.prepare("DELETE FROM otps WHERE id=?").run(otp.id);
      else db.prepare("UPDATE otps SET attempts=attempts+1 WHERE id=?").run(otp.id);
      return res.status(400).json({error:"Reset code is invalid or expired."});
    }
    const user=db.prepare("SELECT id,status FROM users WHERE email=?").get(email);
    if (!user || user.status!=="active") return res.status(400).json({error:"Reset code is invalid or expired."});
    const hash=await bcrypt.hash(password,12);
    db.exec("BEGIN IMMEDIATE");
    try {
      db.prepare("UPDATE users SET password_hash=?,token_version=token_version+1 WHERE id=?").run(hash,user.id);
      db.prepare("DELETE FROM otps WHERE target=? AND channel=?").run(email,"password_reset");
      db.exec("COMMIT");
    } catch (txError) {
      db.exec("ROLLBACK");
      throw txError;
    }
    logSecurityEvent("password_reset",email,req);
    return res.json({ok:true,message:"Password reset successful. Please log in with your new password."});
  } catch(e) {
    console.error("Password reset failed:",e.message);
    return res.status(500).json({error:"Password reset failed. Please try again."});
  }
});
app.post("/api/auth/register", async (req,res) => {
  try {
    const {fullName,country,gender,birthDate,email,phone,password,emailOtp}=req.body;
    const em=cleanEmail(email), ph=String(phone||"").trim(), age=ageFromBirthDate(birthDate);
    const countries=await countryListPromise;
    const validCountry=countries.some(c=>c.name===country);
    if (!String(fullName||"").trim() || String(fullName).trim().length>80 || !validCountry ||
        !["Male","Female","Third Gender"].includes(gender) || age<18 || age>120 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em) || !/^\+[1-9]\d{7,14}$/.test(ph) ||
        !validPassword(password)) {
      return res.status(400).json({error:"Check all fields. You must be 18+, and password needs 8+ characters with a letter, number and special character."});
    }
    if (!emailOtp) return res.status(400).json({error:"Verify your email with the OTP first."});
    const verifyEmail=db.prepare("SELECT * FROM otps WHERE target=? AND channel='email' AND expires_at>? ORDER BY id DESC LIMIT 1").get(em,Date.now());
    if (!verifyEmail || !(await bcrypt.compare(String(emailOtp),verifyEmail.code_hash))) return res.status(400).json({error:"Email OTP is invalid or expired."});
    const exists=db.prepare("SELECT id FROM users WHERE email=? OR phone=?").get(em,ph);
    if (exists) return res.status(409).json({error:"Email or phone already registered."});
    const hash=await bcrypt.hash(password,12);
    const info=db.prepare(`INSERT INTO users(full_name,country,gender,age,birth_date,email,phone,password_hash,email_verified,phone_verified)
      VALUES(?,?,?,?,?,?,?, ?,1,0)`).run(String(fullName).trim(),country,gender,age,birthDate,em,ph,hash);
    const code="GFS-"+String(info.lastInsertRowid).padStart(5,"0");
    db.prepare("UPDATE users SET user_code=? WHERE id=?").run(code,info.lastInsertRowid);
    db.prepare("DELETE FROM otps WHERE target=? AND channel='email'").run(em);
    const user=db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid);
    res.status(201).json({token:tokenFor(user),user:selfUser(user),message:"Account created."});
  } catch(e) { console.error("Registration error:",e.message); res.status(500).json({error:"Registration failed. Please check the fields and try again."}); }
});
app.post("/api/auth/login", async (req,res) => {
  const email=cleanEmail(req.body.email), password=String(req.body.password||"");
  const user=db.prepare("SELECT * FROM users WHERE email=?").get(email);
  const passwordMatch = user ? await bcrypt.compare(password,user.password_hash) : false;


  if (!user || user.status!=="active" || !passwordMatch) {
    logSecurityEvent("failed_login",email,req);
    return res.status(401).json({error:"Email or password is incorrect, or account is unavailable."});
  }
  if (user.role==="admin") logSecurityEvent("admin_login",email,req);
  res.json({token:tokenFor(user),user:selfUser(user)});
});
app.get("/api/me",auth,(req,res)=>res.json({user:selfUser(req.user),isAdmin:req.user.role==="admin"}));
app.get("/api/profile/me",auth,(req,res)=>{const u=db.prepare("SELECT user_code,full_name,country,gender,birth_date,email,phone,bio FROM users WHERE id=?").get(req.user.id);const friendCount=db.prepare("SELECT COUNT(*) n FROM friendships WHERE user_a=? OR user_b=?").get(req.user.id,req.user.id).n;res.json({profile:{userId:u.user_code,name:u.full_name,country:u.country,gender:u.gender,birthDate:u.birth_date,email:u.email,phone:u.phone,bio:u.bio,friendCount}});});

app.patch("/api/profile/bio",auth,(req,res)=>{const bio=String(req.body.bio||"").trim();if(bio.length>300)return res.status(400).json({error:"Bio must be 300 characters or less."});db.prepare("UPDATE users SET bio=? WHERE id=?").run(bio,req.user.id);res.json({ok:true,bio});});
const gfsSearchLimiter=rateLimit({windowMs:60_000,limit:15,standardHeaders:true,legacyHeaders:false,message:{error:"Too many searches. Try again later."}});
app.get("/api/users/search/:userCode",auth,gfsSearchLimiter,(req,res)=>{const code=String(req.params.userCode||"").trim().toUpperCase();if(!/^GFS-[A-Z0-9]{3,12}$/.test(code))return res.status(400).json({error:"Enter a valid GFS ID."});const u=db.prepare("SELECT id,user_code,full_name,country,bio FROM users WHERE user_code=? AND role='user' AND status='active'").get(code);if(!u||u.id===req.user.id)return res.status(404).json({error:"User not found."});const blocked=db.prepare("SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)").get(req.user.id,u.id,u.id,req.user.id);if(blocked)return res.status(404).json({error:"User not found."});const a=Math.min(req.user.id,u.id),b=Math.max(req.user.id,u.id);const friends=!!db.prepare("SELECT 1 FROM friendships WHERE user_a=? AND user_b=?").get(a,b);res.json({user:friends?{userId:u.user_code,country:u.country,name:u.full_name,bio:u.bio,isFriend:true}:{userId:u.user_code,country:u.country,isFriend:false}});});
const waiting = new Map();
const active = new Map();
const randomRoomMessages = new Map();
const randomRoomReactions = new Map();
function compatible(a,b) {
  if (a.user.id===b.user.id) return false;
  if (a.country!=="All Countries" && a.country!==b.user.country) return false;
  if (b.country!=="All Countries" && b.country!==a.user.country) return false;
  return !db.prepare("SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)")
    .get(a.user.id,b.user.id,b.user.id,a.user.id);
}
function closeRoom(userId, message) {
  const session=active.get(userId);
  if (!session) return;
  io.to(session.room).emit("chat-ended",{message});
  randomRoomMessages.delete(session.room);
  randomRoomReactions.delete(session.room);
  for (const [id,value] of active) if(value.room===session.room) active.delete(id);
}
function matchEntry(socket, country="All Countries") {
  waiting.delete(socket.user.id);
  const entry={socketId:socket.id,user:socket.user,country};
  const match=[...waiting.values()].find(x=>compatible(entry,x));
  if (!match) {
    waiting.set(socket.user.id,entry);
    socket.emit("waiting",{message:"Looking for a friend around the world…"});
    return;
  }
  waiting.delete(match.user.id);
  const room="room-"+crypto.randomUUID();
  randomRoomMessages.set(room,[]);
  randomRoomReactions.set(room,new Map());
  active.set(socket.user.id,{room,peer:match.user.id});
  active.set(match.user.id,{room,peer:socket.user.id});
  const peerSocket=io.sockets.sockets.get(match.socketId);
  socket.join(room); peerSocket?.join(room);
  socket.emit("matched",{room,peer:strangerUser(match.user)});
  peerSocket?.emit("matched",{room,peer:strangerUser(socket.user)});
}
io.use((socket,next)=>{
  try {
    const p=jwt.verify(socket.handshake.auth?.token,JWT_SECRET);
    const u=db.prepare("SELECT * FROM users WHERE id=? AND status='active'").get(p.id);
    if (!u) throw new Error("inactive");
    socket.user=u; next();
  } catch { next(new Error("Unauthorized")); }
});
io.on("connection",socket=>{
  let userSocketIds=onlineSockets.get(socket.user.id);if(!userSocketIds)onlineSockets.set(socket.user.id,userSocketIds=new Set());userSocketIds.add(socket.id);
  socket.on("join-random",({country="All Countries"}={})=>matchEntry(socket,country));
  socket.on("stranger-message",({text,replyToId=null}={})=>{const session=active.get(socket.user.id);if(!session||typeof text!=="string"||!text.trim()||text.length>2000)return;const messages=randomRoomMessages.get(session.room);if(!messages)return;let replyTo=null;if(replyToId){const target=messages.find(m=>m.id===replyToId);if(!target)return;replyTo={id:target.id,from:target.from,text:target.text};}const message={id:crypto.randomUUID(),from:socket.user.user_code,text:text.trim(),at:new Date().toISOString(),replyTo};messages.push(message);socket.emit("stranger-message-sent",message);socket.to(session.room).emit("stranger-message",message);});
  socket.on("stranger-reaction",({messageId,emoji}={})=>{const session=active.get(socket.user.id);if(!session)return;const messages=randomRoomMessages.get(session.room)||[];if(!messages.some(m=>m.id===messageId))return;const allowed=["❤️","🥰","🤣","😮","🥺","👍","😡"];if(!allowed.includes(emoji))return;const reactions=randomRoomReactions.get(session.room);if(!reactions)return;let byMessage=reactions.get(messageId);if(!byMessage)reactions.set(messageId,byMessage=new Map());byMessage.set(socket.user.user_code,emoji);io.to(session.room).emit("stranger-reaction",{messageId,emoji,from:socket.user.user_code});});
  socket.on("next-stranger",({country="All Countries"}={})=>{closeRoom(socket.user.id,"Your chat partner moved to the next person.");waiting.delete(socket.user.id);matchEntry(socket,country);});
  socket.on("end-chat",()=>{closeRoom(socket.user.id,"Chat ended.");waiting.delete(socket.user.id);});
  socket.on("disconnect",()=>{waiting.delete(socket.user.id);closeRoom(socket.user.id,"Your chat partner disconnected.");const ids=onlineSockets.get(socket.user.id);if(ids){ids.delete(socket.id);if(ids.size===0){onlineSockets.delete(socket.user.id);db.prepare("UPDATE users SET last_seen=? WHERE id=?").run(new Date().toISOString(),socket.user.id);}}});
});

app.post("/api/friends/request",auth,(req,res)=>{
  const target=db.prepare("SELECT * FROM users WHERE user_code=? AND status='active'").get(req.body.userId);
  if(!target || target.id===req.user.id) return res.status(404).json({error:"User not found."});
  try { db.prepare("INSERT INTO friend_requests(sender_id,receiver_id) VALUES(?,?)").run(req.user.id,target.id); res.json({ok:true}); }
  catch { res.status(409).json({error:"Request already exists."}); }
});
app.get("/api/friends/status/:userId",auth,(req,res)=>{
  const target=db.prepare("SELECT id FROM users WHERE user_code=? AND status='active'").get(req.params.userId);
  if(!target || target.id===req.user.id) return res.status(404).json({error:"User not found."});

  const a=Math.min(req.user.id,target.id), b=Math.max(req.user.id,target.id);
  const friendship=db.prepare("SELECT 1 FROM friendships WHERE user_a=? AND user_b=?").get(a,b);
  if(friendship) return res.json({status:"friends"});

  const outgoing=db.prepare("SELECT id FROM friend_requests WHERE sender_id=? AND receiver_id=? AND status='pending'").get(req.user.id,target.id);
  if(outgoing) return res.json({status:"pending",requestId:outgoing.id});

  const incoming=db.prepare("SELECT id FROM friend_requests WHERE sender_id=? AND receiver_id=? AND status='pending'").get(target.id,req.user.id);
  if(incoming) return res.json({status:"incoming",requestId:incoming.id});

  res.json({status:"none"});
});

app.delete("/api/friends/request/:userId",auth,(req,res)=>{
  const target=db.prepare("SELECT id FROM users WHERE user_code=?").get(req.params.userId);
  if(!target) return res.status(404).json({error:"User not found."});
  const result=db.prepare("DELETE FROM friend_requests WHERE sender_id=? AND receiver_id=? AND status='pending'").run(req.user.id,target.id);
  res.json({ok:true,cancelled:result.changes>0});
});

app.get("/api/friends/requests",auth,(req,res)=>{
  const rows=db.prepare(`SELECT fr.id,u.user_code,u.country FROM friend_requests fr JOIN users u ON u.id=fr.sender_id WHERE fr.receiver_id=? AND fr.status='pending'`).all(req.user.id);
  res.json({requests:rows});
});
app.post("/api/friends/respond",auth,(req,res)=>{
  const id=Number(req.body.requestId), action=req.body.action;
  if(!["accept","reject"].includes(action)) return res.status(400).json({error:"Invalid action."});
  const r=db.prepare("SELECT * FROM friend_requests WHERE id=? AND receiver_id=? AND status='pending'").get(id,req.user.id);
  if(!r) return res.status(404).json({error:"Request not found."});
  db.prepare("UPDATE friend_requests SET status=? WHERE id=?").run(action==="accept"?"accepted":"rejected",id);
  if(action==="accept") db.prepare("INSERT OR IGNORE INTO friendships(user_a,user_b) VALUES(?,?)").run(Math.min(r.sender_id,r.receiver_id),Math.max(r.sender_id,r.receiver_id));
  res.json({ok:true});
});
app.get("/api/friends",auth,(req,res)=>{
  const rows=db.prepare(`SELECT u.* FROM friendships f JOIN users u ON u.id=CASE WHEN f.user_a=? THEN f.user_b ELSE f.user_a END WHERE f.user_a=? OR f.user_b=?`)
    .all(req.user.id,req.user.id,req.user.id);
  const getNickname=db.prepare("SELECT nickname FROM friend_nicknames WHERE owner_id=? AND friend_id=?");
  res.json({friends:rows.map(u=>({
    userId:u.user_code, username:u.user_code, name:u.full_name,
    country:u.country, bio:u.bio,
    nickname:getNickname.get(req.user.id,u.id)?.nickname || ""
  }))});
});

app.post("/api/friends/nickname",auth,(req,res)=>{
  const userId=String(req.body.userId||"").trim();
  const nickname=String(req.body.nickname||"").trim();
  const friend=db.prepare("SELECT id FROM users WHERE user_code=? AND status='active'").get(userId);
  if(!friend || friend.id===req.user.id)
    return res.status(404).json({error:"Friend not found."});
  const friendship=db.prepare("SELECT 1 FROM friendships WHERE (user_a=? AND user_b=?) OR (user_a=? AND user_b=?)")
    .get(Math.min(req.user.id,friend.id),Math.max(req.user.id,friend.id),
         Math.min(req.user.id,friend.id),Math.max(req.user.id,friend.id));
  if(!friendship) return res.status(403).json({error:"You must be friends first."});
  if(!nickname || nickname.length>30)
    return res.status(400).json({error:"Nickname must be 1 to 30 characters."});
  db.prepare("INSERT INTO friend_nicknames(owner_id,friend_id,nickname) VALUES(?,?,?) ON CONFLICT(owner_id,friend_id) DO UPDATE SET nickname=excluded.nickname,updated_at=CURRENT_TIMESTAMP")
    .run(req.user.id,friend.id,nickname);
  res.json({ok:true});
});
app.delete("/api/friends/nickname/:userId",auth,(req,res)=>{
  const friend=db.prepare("SELECT id FROM users WHERE user_code=?").get(req.params.userId);
  if(!friend) return res.status(404).json({error:"Friend not found."});
  db.prepare("DELETE FROM friend_nicknames WHERE owner_id=? AND friend_id=?")
    .run(req.user.id,friend.id);
  res.json({ok:true});
});

app.post("/api/block",auth,(req,res)=>{
  const u=db.prepare("SELECT id FROM users WHERE user_code=?").get(req.body.userId);
  if(!u || u.id===req.user.id) return res.status(400).json({error:"Invalid user."});
  db.prepare("INSERT OR IGNORE INTO blocks(blocker_id,blocked_id) VALUES(?,?)").run(req.user.id,u.id);
  res.json({ok:true});
});
app.post("/api/report",auth,(req,res)=>{
  const u=db.prepare("SELECT id FROM users WHERE user_code=?").get(req.body.userId);
  const excerpt=String(req.body.messageExcerpt||"").trim().slice(0,1000);
  const reason=String(req.body.reason||"Other").slice(0,80);
  if(!u || !excerpt) return res.status(400).json({error:"Select a message and a user to report."});
  db.prepare("INSERT INTO reports(reporter_id,reported_user_id,message_excerpt,reason) VALUES(?,?,?,?)").run(req.user.id,u.id,excerpt,reason);
  res.json({ok:true,message:"Report submitted."});
});
app.get("/api/admin/reports",auth,adminOnly,(req,res)=>{
  const rows=db.prepare(`SELECT r.id,r.message_excerpt,r.reason,r.status,r.created_at,a.user_code reporter,b.user_code reported FROM reports r JOIN users a ON a.id=r.reporter_id JOIN users b ON b.id=r.reported_user_id ORDER BY r.id DESC LIMIT 100`).all();
  res.json({reports:rows});
});
app.post("/api/admin/users/:id/status",auth,adminOnly,(req,res)=>{
  const id=Number(req.params.id), status=req.body.status;
  if(!["active","suspended","banned"].includes(status)) return res.status(400).json({error:"Invalid status."});
  if(id===req.user.id) return res.status(400).json({error:"Cannot change your own status."});
  db.prepare("UPDATE users SET status=? WHERE id=? AND role='user'").run(status,id);
  db.prepare("INSERT INTO admin_audit(admin_id,target_user_id,action) VALUES(?,?,?)").run(req.user.id,id,"status:"+status);
  res.json({ok:true});
});
app.get("/api/admin/stats",auth,adminOnly,(req,res)=>res.json({
  totalUsers:db.prepare("SELECT COUNT(*) n FROM users WHERE role='user'").get().n,
  onlineUsers:[...onlineSockets.keys()].filter(id=>db.prepare("SELECT role FROM users WHERE id=?").get(id)?.role==="user").length,
  openReports:db.prepare("SELECT COUNT(*) n FROM reports WHERE status='open'").get().n
}));

// Global Friend Stranger: private friend chat API
function getAcceptedFriend(userId, currentId) {
  const friend = db.prepare(
    "SELECT id,user_code FROM users WHERE user_code=? AND status='active'"
  ).get(userId);
  if (!friend || friend.id === currentId) return null;
  const a = Math.min(currentId, friend.id);
  const b = Math.max(currentId, friend.id);
  const accepted = db.prepare(
    "SELECT 1 FROM friendships WHERE user_a=? AND user_b=?"
  ).get(a, b);
  return accepted ? friend : null;
}

app.post("/api/friends/:userId/messages/:messageId/reaction",auth,(req,res)=>{const friend=getAcceptedFriend(req.params.userId,req.user.id);if(!friend)return res.status(403).json({error:"You must be friends first."});const messageId=Number(req.params.messageId);const exists=db.prepare("SELECT 1 FROM friend_messages WHERE id=? AND ((sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?))").get(messageId,req.user.id,friend.id,friend.id,req.user.id);if(!exists)return res.status(404).json({error:"Message not found."});const emoji=req.body.emoji;const allowed=["❤️","🥰","🤣","😮","🥺","👍","😡"];if(emoji===null||emoji===""){db.prepare("DELETE FROM friend_message_reactions WHERE message_id=? AND user_id=?").run(messageId,req.user.id);return res.json({ok:true});}if(!allowed.includes(emoji))return res.status(400).json({error:"Invalid reaction."});db.prepare("INSERT INTO friend_message_reactions(message_id,user_id,emoji) VALUES(?,?,?) ON CONFLICT(message_id,user_id) DO UPDATE SET emoji=excluded.emoji,created_at=CURRENT_TIMESTAMP").run(messageId,req.user.id,emoji);res.json({ok:true,emoji});});
app.get("/api/friends/:userId/messages",auth,(req,res)=>{const friend=getAcceptedFriend(req.params.userId,req.user.id);if(!friend)return res.status(403).json({error:"You must be friends first."});const rows=db.prepare("SELECT fm.id,fm.sender_id,fm.receiver_id,fm.body,fm.created_at,fm.reply_to,u.user_code,ru.user_code AS reply_user_code,rm.body AS reply_body FROM friend_messages fm JOIN users u ON u.id=fm.sender_id LEFT JOIN friend_messages rm ON rm.id=fm.reply_to LEFT JOIN users ru ON ru.id=rm.sender_id WHERE (fm.sender_id=? AND fm.receiver_id=?) OR (fm.sender_id=? AND fm.receiver_id=?) ORDER BY fm.id DESC LIMIT 100").all(req.user.id,friend.id,friend.id,req.user.id).reverse();const reactions=db.prepare("SELECT r.message_id,r.emoji,r.user_id FROM friend_message_reactions r JOIN friend_messages m ON m.id=r.message_id WHERE (m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?)").all(req.user.id,friend.id,friend.id,req.user.id);const grouped={};for(const r of reactions){(grouped[r.message_id]??=[]).push(r);}res.json({messages:rows.map(m=>({id:m.id,userId:m.user_code,body:m.body,createdAt:m.created_at,mine:m.sender_id===req.user.id,replyTo:m.reply_to?{id:m.reply_to,userId:m.reply_user_code,body:m.reply_body}:null,reactions:(grouped[m.id]||[]).reduce((out,r)=>{let x=out.find(v=>v.emoji===r.emoji);if(!x){x={emoji:r.emoji,count:0,mine:false};out.push(x);}x.count++;if(r.user_id===req.user.id)x.mine=true;return out;},[])}))});});
app.post("/api/friends/:userId/messages",auth,(req,res)=>{const friend=getAcceptedFriend(req.params.userId,req.user.id);if(!friend)return res.status(403).json({error:"You must be friends first."});const body=String(req.body.body||"").trim();if(!body||body.length>2000)return res.status(400).json({error:"Message must be 1 to 2000 characters."});let replyTo=null;if(req.body.replyToId!==undefined&&req.body.replyToId!==null){replyTo=Number(req.body.replyToId);if(!Number.isSafeInteger(replyTo)||replyTo<1)return res.status(400).json({error:"Invalid reply message."});const target=db.prepare("SELECT id FROM friend_messages WHERE id=? AND ((sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?))").get(replyTo,req.user.id,friend.id,friend.id,req.user.id);if(!target)return res.status(400).json({error:"Reply message not found in this chat."});}const result=db.prepare("INSERT INTO friend_messages(sender_id,receiver_id,body,reply_to) VALUES(?,?,?,?)").run(req.user.id,friend.id,body,replyTo);const message=db.prepare("SELECT id,body,created_at FROM friend_messages WHERE id=?").get(result.lastInsertRowid);res.status(201).json({message:{id:message.id,body:message.body,createdAt:message.created_at,mine:true,replyToId:replyTo}});});
// GFS_ADMIN_FULL_V2 - Admin-only dashboard APIs
db.exec(`
CREATE TABLE IF NOT EXISTS app_settings (
 setting_key TEXT PRIMARY KEY,
 setting_value TEXT NOT NULL
);
`);
db.prepare("INSERT OR IGNORE INTO app_settings(setting_key,setting_value) VALUES('ads_enabled','0')").run();

// Full user details: accessible only to authenticated admins.
app.get("/api/admin/monitoring",auth,adminOnly,(req,res)=>{
  const users=db.prepare("SELECT id,user_code,full_name,country,last_seen FROM users WHERE role='user' AND status='active' ORDER BY id DESC LIMIT 500").all();
  const monitored=users.map(u=>({user_code:u.user_code,full_name:u.full_name,country:u.country,status:onlineSockets.has(u.id)?"online":"offline",last_seen:u.last_seen}));
  const online=monitored.filter(u=>u.status==="online");
  const countries={};
  online.forEach(u=>{countries[u.country]=(countries[u.country]||0)+1;});
  res.json({onlineUsers:online.length,users:monitored,countries:Object.entries(countries).map(([country,count])=>({country,count})).sort((a,b)=>b.count-a.count)});
});
app.get("/api/admin/users", auth, adminOnly, (req,res) => {
 const users = db.prepare(`
   SELECT id,user_code,full_name,country,gender,age,email,phone,status,created_at
   FROM users
   WHERE role='user'
   ORDER BY id DESC
   LIMIT 500
 `).all();
 res.json({users});
});

app.get("/api/admin/settings", auth, adminOnly, (req,res) => {
 const row = db.prepare(
   "SELECT setting_value FROM app_settings WHERE setting_key='ads_enabled'"
 ).get();
 res.json({adsEnabled:row?.setting_value === "1"});
});

app.post("/api/admin/settings/ads", auth, adminOnly, (req,res) => {
 if (typeof req.body.enabled !== "boolean")
   return res.status(400).json({error:"Invalid advertisement setting."});
 const value = req.body.enabled ? "1" : "0";
 db.prepare("UPDATE app_settings SET setting_value=? WHERE setting_key='ads_enabled'").run(value);
 db.prepare("INSERT INTO admin_audit(admin_id,target_user_id,action) VALUES(?,?,?)")
   .run(req.user.id,null,"ads:"+value);
 res.json({ok:true,adsEnabled:req.body.enabled});
});

app.get("/api/admin/security",auth,adminOnly,(req,res)=>{const events=db.prepare("SELECT id,event_type,created_at FROM security_events ORDER BY id DESC LIMIT 100").all();const summary=db.prepare("SELECT event_type,COUNT(*) AS count FROM security_events GROUP BY event_type").all();res.json({events,summary});});
app.get("/api/admin/activity", auth, adminOnly, (req,res) => {
 const rows = db.prepare(`
   SELECT id,action,target_user_id,created_at
   FROM admin_audit ORDER BY id DESC LIMIT 100
 `).all();
 res.json({activity:rows});
});

app.get("*",(_req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
server.listen(PORT,()=>console.log(`Global Friend Stranger running on port ${PORT}`));
