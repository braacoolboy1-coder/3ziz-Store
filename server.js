require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
app.set("trust proxy", 1);
const PORT = Number(process.env.PORT || 3000);
const production = process.env.NODE_ENV === "production";
const required = ["SESSION_SECRET", "ADMIN_EMAIL", "ADMIN_PASSWORD"];
for (const key of required) if (!process.env[key]) {
  console.error(`Missing required environment variable: ${key}`);
  process.exit(1);
}
if (process.env.ADMIN_PASSWORD.length < 14) {
  console.error("ADMIN_PASSWORD must be at least 14 characters.");
  process.exit(1);
}

const dataDir = path.join(__dirname, "data");
const uploadDir = path.join(__dirname, "uploads");
fs.mkdirSync(dataDir, {recursive:true});
fs.mkdirSync(uploadDir, {recursive:true});
const db = new Database(path.join(dataDir, "store.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT, game TEXT NOT NULL, package TEXT NOT NULL,
 price_egp INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS orders (
 id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, game TEXT NOT NULL,
 package TEXT NOT NULL, player_id TEXT NOT NULL, payment_method TEXT NOT NULL,
 proof_file TEXT, status TEXT NOT NULL DEFAULT 'Pending',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
`);
const adminEmail = process.env.ADMIN_EMAIL.toLowerCase().trim();
const adminExists = db.prepare("SELECT id FROM users WHERE email=?").get(adminEmail);
if (!adminExists) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(email,password_hash,role) VALUES(?,?,?)").run(adminEmail,hash,"admin");
}

const catalog = {
 "PUBG Mobile":["60 UC","325 UC","660 UC","1800 UC"],
 "Free Fire":["100 Diamonds","310 Diamonds","520 Diamonds","1060 Diamonds"],
 "Roblox":["400 Robux","800 Robux","1700 Robux"],
 "Call of Duty Mobile":["80 CP","420 CP","880 CP","2400 CP"]
};
const methods = ["Vodafone Cash","Visa / Mastercard","InstaPay","Etisalat Cash","Orange Cash"];

app.disable("x-powered-by");
app.use(helmet({contentSecurityPolicy:{
 directives:{
  defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'","'unsafe-inline'"],
  imgSrc:["'self'","data:"],connectSrc:["'self'"],objectSrc:["'none'"],
  upgradeInsecureRequests: production ? [] : null
 }
}}));
app.use(express.json({limit:"30kb"}));
app.use(express.urlencoded({extended:false,limit:"30kb"}));
app.use(session({
 name:"3ziz.sid",secret:process.env.SESSION_SECRET,
 resave:false,saveUninitialized:false,
 store:new SQLiteStore({db:"sessions.sqlite",dir:dataDir}),
 cookie:{httpOnly:true,sameSite:"strict",secure:production,maxAge:1000*60*60*8}
}));
app.use(express.static(path.join(__dirname,"public")));

const authLimiter = rateLimit({windowMs:15*60*1000,limit:10,standardHeaders:"draft-7",legacyHeaders:false});
const orderLimiter = rateLimit({windowMs:60*60*1000,limit:20,standardHeaders:"draft-7",legacyHeaders:false});
function requireAuth(req,res,next){if(!req.session.user)return res.status(401).json({error:"Please sign in first."});next();}
function requireAdmin(req,res,next){if(!req.session.user || req.session.user.role!=="admin")return res.status(403).json({error:"Admin access required."});next();}
function clean(s,max=100){return typeof s==="string" ? s.trim().slice(0,max) : "";}
function sameOrigin(req,res,next){
 const origin=req.get("origin");
 if(origin && origin!==`${req.protocol}://${req.get("host")}`) return res.status(403).json({error:"Request origin rejected."});
 next();
}
app.use("/api",sameOrigin);

app.get("/api/catalog",(req,res)=>res.json({catalog,methods}));
app.get("/api/me",(req,res)=>res.json({user:req.session.user||null}));
app.post("/api/register",authLimiter,async(req,res)=>{
 const email=clean(req.body.email,180).toLowerCase(), password=String(req.body.password||"");
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length<12 || password.length>100)
  return res.status(400).json({error:"Use a valid email and a password of at least 12 characters."});
 if(email===adminEmail) return res.status(400).json({error:"This email cannot be registered as a customer."});
 try{
  const hash=await bcrypt.hash(password,12);
  const info=db.prepare("INSERT INTO users(email,password_hash,role) VALUES(?,?,?)").run(email,hash,"customer");
  req.session.user={id:Number(info.lastInsertRowid),email,role:"customer"};
  res.json({ok:true,user:req.session.user});
 }catch(e){res.status(409).json({error:"An account with this email may already exist."});}
});
app.post("/api/login",authLimiter,async(req,res)=>{
 const email=clean(req.body.email,180).toLowerCase(), password=String(req.body.password||"");
 const user=db.prepare("SELECT id,email,password_hash,role FROM users WHERE email=?").get(email);
 if(!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({error:"Invalid email or password."});
 req.session.regenerate(err=>{
  if(err)return res.status(500).json({error:"Could not start session."});
  req.session.user={id:user.id,email:user.email,role:user.role};
  res.json({ok:true,user:req.session.user});
 });
});
app.post("/api/logout",requireAuth,(req,res)=>req.session.destroy(()=>res.json({ok:true})));

const storage=multer.diskStorage({
 destination:(req,file,cb)=>cb(null,uploadDir),
 filename:(req,file,cb)=>cb(null,crypto.randomUUID()+".jpg")
});
const upload=multer({
 storage,limits:{fileSize:3*1024*1024,files:1},
 fileFilter:(req,file,cb)=>{
  const ok=["image/jpeg","image/png","image/webp"].includes(file.mimetype);
  cb(ok?null:new Error("Only JPG, PNG, or WebP images are accepted."),ok);
 }
});
app.post("/api/orders",requireAuth,orderLimiter,upload.single("proof"),(req,res)=>{
 const game=clean(req.body.game,60), pack=clean(req.body.package,60);
 const player=clean(req.body.playerId,60), method=clean(req.body.paymentMethod,40);
 if(!catalog[game] || !catalog[game].includes(pack) || !player || !methods.includes(method)){
  if(req.file)fs.unlinkSync(req.file.path);
  return res.status(400).json({error:"Check the game, package, Player ID, and payment method."});
 }
 const id="3Z-"+crypto.randomBytes(4).toString("hex").toUpperCase();
 db.prepare("INSERT INTO orders(id,user_id,game,package,player_id,payment_method,proof_file) VALUES(?,?,?,?,?,?,?)")
  .run(id,req.session.user.id,game,pack,player,method,req.file?req.file.filename:null);
 res.json({ok:true,orderId:id,status:"Pending"});
});
app.get("/api/orders",requireAuth,(req,res)=>{
 const rows=req.session.user.role==="admin"
  ? db.prepare("SELECT o.id,o.game,o.package,o.player_id,o.payment_method,o.proof_file,o.status,o.created_at,u.email FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC").all()
  : db.prepare("SELECT id,game,package,player_id,payment_method,status,created_at FROM orders WHERE user_id=? ORDER BY created_at DESC").all(req.session.user.id);
 res.json({orders:rows});
});
app.patch("/api/admin/orders/:id",requireAdmin,(req,res)=>{
 const status=clean(req.body.status,20);
 if(!["Pending","Processing","Completed","Rejected"].includes(status))return res.status(400).json({error:"Invalid status."});
 const result=db.prepare("UPDATE orders SET status=? WHERE id=?").run(status,clean(req.params.id,30));
 if(!result.changes)return res.status(404).json({error:"Order not found."});
 res.json({ok:true});
});
app.get("/api/admin/proof/:filename",requireAdmin,(req,res)=>{
 const name=path.basename(req.params.filename);
 if(name!==req.params.filename)return res.sendStatus(400);
 const file=path.join(uploadDir,name);
 if(!fs.existsSync(file))return res.sendStatus(404);
 res.sendFile(file);
});
app.get("/api/health",(req,res)=>res.json({ok:true}));
app.use((err,req,res,next)=>{
 console.error(err.message);
 if(err instanceof multer.MulterError)return res.status(400).json({error:"Upload rejected. Image limit is 3 MB."});
 res.status(400).json({error:err.message||"Request failed."});
});
app.listen(PORT,()=>console.log(`3ziz Store running on http://localhost:${PORT}`));
