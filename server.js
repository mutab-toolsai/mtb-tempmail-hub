// Temp Mail Generator hub: relay + update channel + admin panel (config, announcements, stats, users).
// Privacy fence: stores only config/content/announcements, anonymous install counts and sign-in profiles. Never mail content.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const ALLOWED = ['api.mail.tm', 'api.mail.gw', 'api.guerrillamail.com'];
const PORT = process.env.PORT || 3000;

const MJ_KEY = process.env.MJ_API_KEY || '';
const MJ_SECRET = process.env.MJ_SECRET_KEY || '';
const MAIL_KEY = process.env.BREVO_API_KEY || '';
const MAIL_FROM = process.env.MAIL_FROM || '';
const mailReady = () => !!(MAIL_FROM && ((MJ_KEY && MJ_SECRET) || MAIL_KEY));
const sha = (x) => crypto.createHash('sha256').update(String(x)).digest('hex');
function hashPw(pw) { const salt = crypto.randomBytes(16).toString('hex'); return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex'); }
function checkPw(pw, st) { const [salt, h] = String(st).split(':'); if (!salt || !h) return false; const x = crypto.scryptSync(pw, salt, 64); const y = Buffer.from(h, 'hex'); return x.length === y.length && crypto.timingSafeEqual(x, y); }
function normEmail(e) { e = String(e || '').trim().toLowerCase(); return /^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,190}\.[a-z]{2,}$/.test(e) && e.length <= 254 ? e : ''; }
function cleanName(n) { n = String(n || '').replace(/[\u0000-\u001f]/g, '').trim().slice(0, 60); return n; }
function clientIp(req) { return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim(); }
const rateMap = new Map();
function rate(key, max, windowMs) { const now = Date.now(); const a = (rateMap.get(key) || []).filter((t) => now - t < windowMs); if (a.length >= max) { rateMap.set(key, a); return false; } a.push(now); rateMap.set(key, a); if (rateMap.size > 5000) rateMap.clear(); return true; }
async function sendMail(to, subject, text) {
  if (MJ_KEY && MJ_SECRET) {
    const r = await fetch('https://api.mailjet.com/v3.1/send', { method: 'POST', headers: { authorization: 'Basic ' + Buffer.from(MJ_KEY + ':' + MJ_SECRET).toString('base64'), 'content-type': 'application/json' },
      body: JSON.stringify({ Messages: [{ From: { Email: MAIL_FROM, Name: 'Temp Mail Generator' }, To: [{ Email: to }], Subject: subject, TextPart: text }] }) });
    if (!r.ok) throw new Error('mail ' + r.status);
    return;
  }
  const r = await fetch('https://api.brevo.com/v3/smtp/email', { method: 'POST', headers: { 'api-key': MAIL_KEY, 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ sender: { email: MAIL_FROM, name: 'Temp Mail Generator' }, to: [{ email: to }], subject, textContent: text }) });
  if (!r.ok) throw new Error('mail ' + r.status);
}
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SECRET = process.env.SESSION_SECRET || crypto.createHash('sha256').update('s:' + ADMIN_PASSWORD).digest('hex');
let pool = null;
if (process.env.DATABASE_URL || process.env.PGHOST) {
  const { Pool } = require('pg');
  pool = new Pool({ connectionString: process.env.DATABASE_URL || undefined, ssl: { rejectUnauthorized: false }, max: 3 });
}
const KEYS = ['config', 'announcements', 'maintenance', 'update', 'server'];
const DEFAULTS = {
  config: { features: {}, texts: {} },
  announcements: [],
  maintenance: { on: false, message: '' },
  update: null,
  server: { state: 'running', message: '' },
};
const mem = {}; // fallback when no database

async function initDb() {
  if (!pool) return;
  await pool.query('create table if not exists kv(key text primary key, value jsonb not null)');
  await pool.query("create table if not exists custom_sections(id text primary key, title text not null, description text not null default '', hidden boolean not null default false, state text not null default 'open' check (state in ('open','maintenance','development')), pin_hash text, updated_at timestamptz not null default now())");
  await pool.query('create table if not exists installs(id text primary key, version int, version_name text, android text, first_seen timestamptz default now(), last_seen timestamptz default now(), pings int default 1)');
  await pool.query('create table if not exists app_users(id text primary key, name text, email text, photo text, provider text, created timestamptz default now(), last_login timestamptz default now())');
  await pool.query('create table if not exists pending_signups(email text primary key, name text, pw_hash text, code_hash text, install_id text, app_version text, expires timestamptz, attempts int default 0)');
  for (const c of ["role text default 'user'", 'session_hash text', 'name_custom boolean default false', 'pw_hash text', 'install_id text', 'app_version text', 'last_seen timestamptz']) await pool.query('alter table app_users add column if not exists ' + c);
  await pool.query('create table if not exists messages(id bigserial primary key, from_id text, from_name text, to_id text, body text, created timestamptz default now(), read boolean default false)');
}
async function getKv(k) {
  if (!pool) return mem[k] !== undefined ? mem[k] : DEFAULTS[k];
  const r = await pool.query('select value from kv where key=$1', [k]);
  return r.rows.length ? r.rows[0].value : DEFAULTS[k];
}
async function setKv(k, v) {
  if (!pool) { mem[k] = v; return; }
  await pool.query('insert into kv(key,value) values($1,$2) on conflict(key) do update set value=excluded.value', [k, JSON.stringify(v)]);
}

function send(res, code, body, type, extra) {
  res.writeHead(code, Object.assign({ 'Content-Type': type || 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }, extra || {}));
  res.end(body);
}
const json = (res, code, o, extra) => send(res, code, JSON.stringify(o), 'application/json; charset=utf-8', extra);
async function readBody(req, max) {
  const chunks = []; let n = 0;
  for await (const c of req) { n += c.length; if (n > (max || 1e6)) throw new Error('too large'); chunks.push(c); }
  return Buffer.concat(chunks);
}
async function readJson(req) { const b = await readBody(req, 2e5); return b.length ? JSON.parse(b.toString()) : {}; }

// ---- admin session ----
const sign = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
function makeSession() { const exp = Date.now() + 12 * 3600e3; const p = String(exp); return p + '.' + sign(p); }
function authed(req) {
  if (!ADMIN_PASSWORD) return false;
  const m = (req.headers.cookie || '').match(/(?:^|;\s*)sid=([^;]+)/);
  if (!m) return false;
  const [p, s] = m[1].split('.');
  if (!p || !s || sign(p) !== s) return false;
  return Number(p) > Date.now();
}
const attempts = new Map();
function limited(ip) {
  const now = Date.now(); const a = (attempts.get(ip) || []).filter((t) => now - t < 600e3);
  attempts.set(ip, a); return a.length >= 6;
}
function safeEq(a, b) {
  const x = crypto.createHash('sha256').update(a).digest(); const y = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(x, y);
}

// ---- app user sessions (panel, staff list, messages) ----
const ONLINE_MS = 3 * 60e3;
function cleanRole(r) { r = String(r || '').replace(/[\u0000-\u001f]/g, '').trim().slice(0, 30); return r; }
async function getUser(req, touch) {
  const s = String(req.headers['x-session'] || '');
  if (!pool || !/^[a-f0-9]{48}$/.test(s)) return null;
  const hash = sha(s);
  const u = (await pool.query('select id,name,email,role from app_users where session_hash=$1', [hash])).rows[0];
  if (u && touch) pool.query('update app_users set last_seen=now() where id=$1', [u.id]).catch(() => {});
  return u || null;
}
const STAFF = "('developer','admin')";
const isStaff = (u) => u && (u.role === 'developer' || u.role === 'admin');

// ---- control relay (single source of truth for server state) ----
const RELAY = 'https://gentle-bird-3fa3.tmgapp-k7q2x9.workers.dev';
let relayCache = null;
async function relayStatus(force) {
  if (!force && relayCache && Date.now() - relayCache.t < 8000) return relayCache.v;
  try {
    const r = await fetch(RELAY + '/status');
    if (r.ok) { const j = await r.json(); if (j && j.server && j.server.state) { relayCache = { t: Date.now(), v: j.server }; return j.server; } }
  } catch (e) {}
  return null;
}

// ---- public config ----
async function publicConfig() {
  const [config, anns, maint, upd, srv] = await Promise.all(KEYS.map(getKv));
  const now = Date.now();
  const active = (anns || []).filter((a) => a.active !== false && (!a.expires || new Date(a.expires).getTime() > now));
  const rs = await relayStatus();
  const srvMsg = (srv && srv.message) || '';
  const server = rs ? { state: rs.state, message: srvMsg || rs.message || '', at: rs.at || now } : (srv || DEFAULTS.server);
  const out = { ts: now, config: config || DEFAULTS.config, announcements: active, maintenance: maint || DEFAULTS.maintenance, update: upd, server };
  try { const op = await getKv('operation'); if (op && Number(op.targetAt) > now - 120000) out.operation = op; } catch (e) {}
  return out;
}

async function stats() {
  if (!pool) return { total: 0, active24h: 0, active7d: 0, byVersion: [], byAndroid: [], note: 'no database' };
  const q = async (s) => (await pool.query(s)).rows;
  const t = (await q('select count(*)::int c from installs'))[0].c;
  const a1 = (await q("select count(*)::int c from installs where last_seen > now() - interval '24 hours'"))[0].c;
  const a7 = (await q("select count(*)::int c from installs where last_seen > now() - interval '7 days'"))[0].c;
  const byV = await q('select coalesce(version_name,\'?\') v, count(*)::int c from installs group by 1 order by 2 desc limit 20');
  const byA = await q('select coalesce(android,\'?\') v, count(*)::int c from installs group by 1 order by 2 desc limit 20');
  const users = (await q('select count(*)::int c from app_users'))[0].c;
  return { total: t, active24h: a1, active7d: a7, byVersion: byV, byAndroid: byA, users };
}

const sectionId = /^[a-f0-9]{24}$/;
const sectionPin = /^[0-9]{6,16}$/;
const sectionFields = 'id,title,description,hidden,state,pin_hash';
function sectionMeta(s) { return { id:s.id,title:s.title,state:s.state,locked:s.pin_hash !== null }; }
function adminSection(s) { return { ...sectionMeta(s),description:s.description,hidden:s.hidden }; }
function readSection(b) {
  if (!b || typeof b.title !== 'string' || typeof b.description !== 'string' || typeof b.hidden !== 'boolean' || !['open','maintenance','development'].includes(b.state)) return null;
  const title=b.title.trim(), desc=b.description.trim();
  if (!title || title.length>80 || desc.length>2000 || /[\u0000-\u001f]/.test(title) || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(desc)) return null;
  if (b.pin !== undefined && (typeof b.pin !== 'string' || !sectionPin.test(b.pin))) return null;
  if (b.clearPin !== undefined && typeof b.clearPin !== 'boolean') return null;
  if (b.pin !== undefined && b.clearPin) return null;
  return { title,desc,hidden:b.hidden,state:b.state,pin:b.pin,clearPin:b.clearPin === true };
}
async function sectionById(id, visible) {
  return (await pool.query('select '+sectionFields+' from custom_sections where id=$1'+(visible?' and hidden=false':''), [id])).rows[0];
}
async function memberSections(req, res, p) {
  if (!pool) return json(res,503,{error:'service unavailable'});
  const u=await getUser(req,false);
  if (!u) return json(res,401,{error:'no session'});
  if (p==='/api/sections' && req.method==='GET') {
    const r=await pool.query('select id,title,state,(pin_hash is not null) locked from custom_sections where hidden=false order by title,id limit 100');
    return json(res,200,{sections:r.rows});
  }
  const m=p.match(/^\/api\/sections\/([a-f0-9]{24})(\/unlock)?$/);
  if (!m || (m[2] ? req.method!=='POST' : req.method!=='GET')) return json(res,404,{error:'not found'});
  let supplied=null;
  if (m[2]) {
    if (!rate('section-user:'+u.id,10,900e3) || !rate('section-net:'+clientIp(req),30,900e3)) return json(res,429,{error:'try again later'});
    supplied=await readJson(req);
  }
  const s=await sectionById(m[1],true);
  if (!s) return json(res,404,{error:'not found'});
  const meta=sectionMeta(s);
  if (s.state!=='open') return json(res,200,meta);
  if (!meta.locked) return json(res,200,{...meta,description:s.description});
  if (!m[2]) return json(res,200,meta);
  if (!supplied || typeof supplied.pin!=='string' || !sectionPin.test(supplied.pin) || !checkPw(supplied.pin,s.pin_hash)) return json(res,403,{error:'denied'});
  return json(res,200,{...meta,description:s.description});
}
async function manageSections(req, res, p) {
  if (!pool) return json(res,503,{error:'service unavailable'});
  if (p==='/admin/api/sections') {
    if (req.method==='GET') {
      const r=await pool.query('select '+sectionFields+' from custom_sections order by title,id limit 100');
      return json(res,200,{sections:r.rows.map(adminSection)});
    }
    if (req.method==='POST') {
      const v=readSection(await readJson(req));
      if (!v) return json(res,400,{error:'invalid section'});
      const id=crypto.randomBytes(12).toString('hex');
      const r=await pool.query('insert into custom_sections(id,title,description,hidden,state,pin_hash) select $1,$2,$3,$4,$5,$6 where (select count(*) from custom_sections)<100 returning '+sectionFields,[id,v.title,v.desc,v.hidden,v.state,v.pin===undefined?null:hashPw(v.pin)]);
      if (!r.rows.length) return json(res,409,{error:'section limit'});
      return json(res,201,adminSection(r.rows[0]));
    }
  }
  const id=p.slice('/admin/api/sections/'.length);
  if (!sectionId.test(id)) return json(res,404,{error:'not found'});
  if (req.method==='PUT') {
    const v=readSection(await readJson(req));
    if (!v) return json(res,400,{error:'invalid section'});
    const replace=v.clearPin || v.pin!==undefined;
    const r=await pool.query('update custom_sections set title=$2,description=$3,hidden=$4,state=$5,pin_hash=case when $6 then $7 else pin_hash end,updated_at=now() where id=$1 returning '+sectionFields,[id,v.title,v.desc,v.hidden,v.state,replace,v.pin===undefined?null:hashPw(v.pin)]);
    return r.rows.length?json(res,200,adminSection(r.rows[0])):json(res,404,{error:'not found'});
  }
  if (req.method==='DELETE') {
    const r=await pool.query('delete from custom_sections where id=$1',[id]);
    return r.rowCount?json(res,200,{ok:true}):json(res,404,{error:'not found'});
  }
  return json(res,404,{error:'not found'});
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  if (p === '/' || p === '/health') return send(res, 200, 'ok');

  // update channel (dynamic from panel if set, else static file)
  if (p === '/update/version.json') {
    const u = await getKv('update');
    if (u) return json(res, 200, u);
  }
  if (p === '/update/admin-version.json') {
    return json(res, 200, {"versionCode": 13, "versionName": "1.12", "notes": "• إصلاح خطأ \"الخادم غير مستيقظ\": أوامر الخادم تنفذ عبر الوسيط مباشرة عند تعذر الوصول إلى اللوحة، فتعمل حتى والخادم متوقف.\n• عند تعذر الاتصال باللوحة ينفذ الأمر بعد المهلة المحددة مباشرة عبر الوسيط.\n• إصلاحات وتحسينات عامة.", "apk": ["https://mtb-tempmail-hub.onrender.com/update/19-TempMailAdmin-1.12.apk", "https://raw.githubusercontent.com/mutab-toolsai/mtb-tempmail-hub/main/19-TempMailAdmin-1.12.apk"]}, { 'Cache-Control': 'no-cache' });
  }
  if (p.startsWith('/update/')) {
    const name = path.basename(p);
    const file = path.join(__dirname, name);
    if (!/^(version\.json|[A-Za-z0-9._-]+\.apk)$/.test(name) || !fs.existsSync(file)) return send(res, 404, 'not found');
    const type = name.endsWith('.json') ? 'application/json' : 'application/vnd.android.package-archive';
    res.writeHead(200, { 'Content-Type': type, 'Content-Length': fs.statSync(file).size, 'Cache-Control': 'no-cache' });
    return fs.createReadStream(file).pipe(res);
  }

  // public app API
  if (p === '/api/sections' || p.startsWith('/api/sections/')) return memberSections(req,res,p);
  if (p === '/api/config' && req.method === 'GET') return json(res, 200, await publicConfig(), { 'Cache-Control': 'no-cache' });
  if (p === '/api/ping' && req.method === 'POST') {
    const b = await readJson(req);
    const id = String(b.id || '').slice(0, 64);
    if (!/^[A-Za-z0-9-]{8,64}$/.test(id)) return json(res, 400, { error: 'bad id' });
    if (pool) await pool.query(
      'insert into installs(id,version,version_name,android) values($1,$2,$3,$4) on conflict(id) do update set last_seen=now(), pings=installs.pings+1, version=excluded.version, version_name=excluded.version_name, android=excluded.android',
      [id, parseInt(b.version) || 0, String(b.versionName || '').slice(0, 20), String(b.android || '').slice(0, 20)]);
    await getUser(req, true);
    return json(res, 200, { ok: true });
  }

  if (p === '/api/signup' && req.method === 'POST') {
    if (!pool) return json(res, 503, { error: 'service unavailable' });
    const ip = clientIp(req);
    if (!rate('su:' + ip, 10, 3600e3)) return json(res, 429, { error: 'too many attempts' });
    const b = await readJson(req);
    const email = normEmail(b.email), name = cleanName(b.name), pw = String(b.password || '');
    if (!email) return json(res, 400, { error: 'bad email' });
    if (!name) return json(res, 400, { error: 'bad name' });
    if (pw.length < 8 || pw.length > 100) return json(res, 400, { error: 'bad password' });
    const ex = await pool.query('select 1 from app_users where email=$1', [email]);
    if (ex.rows.length) return json(res, 409, { error: 'exists' });
    if (!mailReady()) return json(res, 503, { error: 'email not configured' });
    if (!rate('sm:' + email, 1, 60e3)) return json(res, 429, { error: 'wait a minute' });
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
    await pool.query("insert into pending_signups(email,name,pw_hash,code_hash,install_id,app_version,expires,attempts) values($1,$2,$3,$4,$5,$6,now()+interval '30 minutes',0) on conflict(email) do update set name=excluded.name, pw_hash=excluded.pw_hash, code_hash=excluded.code_hash, install_id=excluded.install_id, app_version=excluded.app_version, expires=excluded.expires, attempts=0",
      [email, name, hashPw(pw), sha(code), String(b.installId || '').slice(0, 64), String(b.appVersion || '').slice(0, 20)]);
    try { await sendMail(email, 'رمز التحقق لتطبيق Temp Mail Generator', 'رمز التحقق الخاص بك: ' + code + '\nصالح لمدة 30 دقيقة.\nإذا لم تجد الرسالة فتحقق من مجلد الرسائل غير المرغوبة (Spam/Junk).\nإذا لم تطلب إنشاء حساب فتجاهل هذه الرسالة.'); }
    catch (e) { return json(res, 502, { error: 'email send failed' }); }
    return json(res, 200, { ok: true, pending: true });
  }
  if (p === '/api/verify' && req.method === 'POST') {
    if (!pool) return json(res, 503, { error: 'service unavailable' });
    const b = await readJson(req); const email = normEmail(b.email);
    if (!email || !rate('vf:' + clientIp(req), 30, 3600e3)) return json(res, 429, { error: 'too many attempts' });
    const r = (await pool.query('select * from pending_signups where email=$1', [email])).rows[0];
    if (!r || new Date(r.expires) < new Date()) return json(res, 400, { error: 'expired' });
    if (r.attempts >= 5) { await pool.query('delete from pending_signups where email=$1', [email]); return json(res, 429, { error: 'too many wrong codes' }); }
    if (!safeEq(sha(String(b.code || '').trim()), r.code_hash)) { await pool.query('update pending_signups set attempts=attempts+1 where email=$1', [email]); return json(res, 400, { error: 'wrong code' }); }
    const session = crypto.randomBytes(24).toString('hex');
    const id = 'e_' + sha(email).slice(0, 24);
    const row = (await pool.query("insert into app_users(id,name,email,photo,provider,session_hash,install_id,app_version,pw_hash,name_custom) values($1,$2,$3,'','email',$4,$5,$6,$7,true) on conflict(id) do nothing returning name,email,photo,role",
      [id, r.name, email, sha(session), r.install_id, r.app_version, r.pw_hash])).rows[0];
    await pool.query('delete from pending_signups where email=$1', [email]);
    if (!row) return json(res, 409, { error: 'exists' });
    return json(res, 200, { user: row, session });
  }
  if (p === '/api/login' && req.method === 'POST') {
    if (!pool) return json(res, 503, { error: 'service unavailable' });
    const b = await readJson(req); const email = normEmail(b.email);
    if (!email || !rate('lg:' + clientIp(req), 20, 600e3) || !rate('le:' + email, 8, 600e3)) return json(res, 429, { error: 'too many attempts' });
    const u = (await pool.query('select id,name,email,photo,role,pw_hash from app_users where email=$1', [email])).rows[0];
    if (!u || !u.pw_hash || !checkPw(String(b.password || ''), u.pw_hash)) return json(res, 401, { error: 'wrong email or password' });
    const session = crypto.randomBytes(24).toString('hex');
    await pool.query('update app_users set session_hash=$1, last_login=now(), install_id=$2, app_version=$3 where id=$4', [sha(session), String(b.installId || '').slice(0, 64), String(b.appVersion || '').slice(0, 20), u.id]);
    return json(res, 200, { user: { name: u.name, email: u.email, photo: u.photo, role: u.role }, session });
  }
  if (p === '/api/me' && (req.method === 'GET' || req.method === 'DELETE' || req.method === 'PUT')) {
    const s = String(req.headers['x-session'] || '');
    if (!pool || !/^[a-f0-9]{48}$/.test(s)) return json(res, 401, { error: 'no session' });
    const hash = crypto.createHash('sha256').update(s).digest('hex');
    if (req.method === 'DELETE') { await pool.query('delete from app_users where session_hash=$1', [hash]); return json(res, 200, { ok: true }); }
    if (req.method === 'PUT') {
      const b = await readJson(req); const n = String(b.name || '').replace(/[\u0000-\u001f]/g, '').trim().slice(0, 60);
      if (!n) return json(res, 400, { error: 'bad name' });
      const u = await pool.query('update app_users set name=$1, name_custom=true where session_hash=$2 returning name,email,photo,role', [n, hash]);
      if (!u.rows.length) return json(res, 401, { error: 'no session' });
      return json(res, 200, { user: u.rows[0] });
    }
    const r = await pool.query('select name,email,photo,role from app_users where session_hash=$1', [hash]);
    if (!r.rows.length) return json(res, 401, { error: 'no session' });
    return json(res, 200, { user: r.rows[0] });
  }

  // staff list: who is on the team and who is online (any signed-in user can see)
  if (p === '/api/staff' && req.method === 'GET') {
    const me = await getUser(req, true);
    if (!me) return json(res, 401, { error: 'no session' });
    const users = (await pool.query('select count(*)::int c from app_users')).rows[0].c;
    const online = (await pool.query("select count(*)::int c from app_users where last_seen > now() - interval '3 minutes'")).rows[0].c;
    const staff = (await pool.query("select id,name,role,(last_seen > now() - interval '3 minutes') online from app_users where role in " + STAFF + ' order by name')).rows;
    return json(res, 200, { users, online, staff });
  }

  // private messages between users and the team
  if (p === '/api/messages' && req.method === 'POST') {
    const me = await getUser(req, true);
    if (!me) return json(res, 401, { error: 'no session' });
    if (!rate('msg:' + me.id, 20, 3600e3)) return json(res, 429, { error: 'too many messages' });
    const b = await readJson(req);
    const to = String(b.to || '').slice(0, 64);
    const body = String(b.body || '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').trim().slice(0, 1000);
    if (!body) return json(res, 400, { error: 'empty message' });
    const t = (await pool.query('select id,role from app_users where id=$1', [to])).rows[0];
    const meStaff = me.role === 'developer' || me.role === 'admin';
    if (!t || (!meStaff && !(t.role === 'developer' || t.role === 'admin'))) return json(res, 404, { error: 'no recipient' });
    await pool.query('insert into messages(from_id,from_name,to_id,body) values($1,$2,$3,$4)', [me.id, me.name || me.email, to, body]);
    return json(res, 200, { ok: true });
  }
  if (p === '/api/messages' && req.method === 'GET') {
    const me = await getUser(req, true);
    if (!me) return json(res, 401, { error: 'no session' });
    const rows = (await pool.query('select id,from_id,from_name,body,created,read from messages where to_id=$1 order by id desc limit 100', [me.id])).rows;
    return json(res, 200, { messages: rows });
  }
  if (p === '/api/messages/read' && req.method === 'PUT') {
    const me = await getUser(req, true);
    if (!me) return json(res, 401, { error: 'no session' });
    await pool.query('update messages set read=true where to_id=$1', [me.id]);
    return json(res, 200, { ok: true });
  }

  // in-app control panel (developer rank: full, admin rank: messages only)
  if (p === '/api/panel/overview' && req.method === 'GET') {
    const me = await getUser(req, true);
    if (!me || me.role !== 'developer') return json(res, 403, { error: 'developers only' });
    const q = async (x) => (await pool.query(x)).rows[0].c;
    return json(res, 200, {
      installs: await q('select count(*)::int c from installs'),
      users: await q('select count(*)::int c from app_users'),
      online: await q("select count(*)::int c from app_users where last_seen > now() - interval '3 minutes'"),
      active24h: await q("select count(*)::int c from installs where last_seen > now() - interval '24 hours'"),
    });
  }
  if (p === '/api/panel/users' && req.method === 'GET') {
    const me = await getUser(req, true);
    if (!me || me.role !== 'developer') return json(res, 403, { error: 'developers only' });
    const rows = (await pool.query("select id,name,email,role,created,last_login,app_version,(last_seen > now() - interval '3 minutes') online from app_users order by last_login desc nulls last limit 500")).rows;
    return json(res, 200, { users: rows });
  }
  const pm = p.match(/^\/api\/panel\/users\/([A-Za-z0-9_-]+)\/role$/);
  if (pm && req.method === 'PUT') {
    const me = await getUser(req, true);
    if (!me || me.role !== 'developer') return json(res, 403, { error: 'developers only' });
    if (pm[1] === me.id) return json(res, 400, { error: 'cannot change own rank' });
    const b = await readJson(req); const role = cleanRole(b.role);
    if (!role) return json(res, 400, { error: 'bad rank' });
    await pool.query('update app_users set role=$1 where id=$2', [role, pm[1]]);
    return json(res, 200, { ok: true, role });
  }
  const pd = p.match(/^\/api\/panel\/users\/([A-Za-z0-9_-]+)$/);
  if (pd && req.method === 'DELETE') {
    const me = await getUser(req, true);
    if (!me || me.role !== 'developer') return json(res, 403, { error: 'developers only' });
    if (pd[1] === me.id) return json(res, 400, { error: 'cannot delete own account' });
    await pool.query('delete from messages where from_id=$1 or to_id=$1', [pd[1]]);
    await pool.query('delete from app_users where id=$1', [pd[1]]);
    return json(res, 200, { ok: true });
  }

  // admin
  if (p === '/admin' || p === '/admin/') return send(res, 200, ADMIN_HTML, 'text/html; charset=utf-8');
  if (p === '/admin/login' && req.method === 'POST') {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    if (!ADMIN_PASSWORD) return json(res, 503, { error: 'الإدارة غير مفعلة' });
    if (limited(ip)) return json(res, 429, { error: 'محاولات كثيرة. انتظر عشر دقائق' });
    const b = await readJson(req);
    if (!safeEq(String(b.password || ''), ADMIN_PASSWORD)) { attempts.get(ip).push(Date.now()); return json(res, 401, { error: 'كلمة المرور غير صحيحة' }); }
    return json(res, 200, { ok: true }, { 'Set-Cookie': 'sid=' + makeSession() + '; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200' });
  }
  if (p.startsWith('/admin/api/')) {
    if (!authed(req)) return json(res, 401, { error: 'غير مسجل الدخول' });
    if (p === '/admin/api/sections' || p.startsWith('/admin/api/sections/')) return manageSections(req,res,p);
    if (p === '/admin/api/logout') return json(res, 200, { ok: true }, { 'Set-Cookie': 'sid=; HttpOnly; Secure; Path=/; Max-Age=0' });
    if (p === '/admin/api/stats') return json(res, 200, await stats());
    if (p === '/admin/api/db') return json(res, 200, { database: !!pool });
    const m = p.match(/^\/admin\/api\/kv\/([a-z]+)$/);
    if (m && KEYS.includes(m[1])) {
      if (req.method === 'GET') return json(res, 200, { value: await getKv(m[1]) });
      if (req.method === 'PUT') { const b = await readJson(req); await setKv(m[1], b.value); return json(res, 200, { ok: true }); }
    }
    if (p === '/admin/api/server') {
      if (req.method === 'GET') return json(res, 200, { relay: await relayStatus(true), kv: await getKv('server') });
      if (req.method === 'POST') {
        const b = await readJson(req);
        const map = { stopped: 'stop', running: 'start', restarting: 'restart', updating: 'update' };
        const action = map[String(b.state || '')];
        const msg = String(b.message || '').slice(0, 500);
        const delay = Math.max(0, Math.min(300, Number(b.delaySeconds) || 0));
        const interval = Math.max(5, Math.min(60, Number(b.intervalSec) || 10));
        const runRelay = async () => {
          if (!action || !ADMIN_PASSWORD) return null;
          try { const r = await fetch(RELAY + '/control', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: ADMIN_PASSWORD, action }) }); relayCache = null; return r; } catch (e) { return null; }
        };
        if (action && delay > 0) {
          const labels = { stop: 'إيقاف الخادم', start: 'تشغيل الخادم', restart: 'إعادة تشغيل الخادم', update: 'تحديث الخادم' };
          const targetAt = Date.now() + delay * 1000;
          await setKv('operation', { id: 'op' + Date.now(), action, label: labels[action], targetAt, intervalSec: interval, message: msg, reason: String(b.reason || '').slice(0, 140) });
          setTimeout(() => { runRelay(); }, delay * 1000);
          return json(res, 200, { ok: true, scheduled: true, targetAt, intervalSec: interval });
        }
        if (action) {
          const labels0 = { stop: 'إيقاف الخادم', start: 'تشغيل الخادم', restart: 'إعادة تشغيل الخادم', update: 'تحديث الخادم' };
          await setKv('operation', { id: 'op' + Date.now(), action, label: labels0[action], targetAt: Date.now(), intervalSec: interval, message: msg, immediate: true, reason: String(b.reason || '').slice(0, 140) });
        }
        let relayOk = false, rs = null;
        if (action && ADMIN_PASSWORD) {
          try {
            const r = await fetch(RELAY + '/control', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: ADMIN_PASSWORD, action }) });
            relayOk = r.ok;
            const j = await r.json().catch(() => null);
            rs = j && j.server;
          } catch (e) {}
        }
        await setKv('server', { state: (rs && rs.state) || String(b.state || 'running'), message: msg, at: Date.now() });
        relayCache = null;
        return json(res, 200, { ok: true, relay: relayOk, server: rs });
      }
    }
    if (p === '/admin/api/users' && req.method === 'GET') {
      if (!pool) return json(res, 200, { users: [] });
      return json(res, 200, { users: (await pool.query('select id,name,email,photo,provider,role,install_id,app_version,created,last_login from app_users order by last_login desc limit 500')).rows });
    }
    const rm = p.match(/^\/admin\/api\/users\/([A-Za-z0-9_-]+)\/role$/);
    if (rm && req.method === 'PUT') { const b = await readJson(req); const role = cleanRole(b.role) || 'user'; if (pool) await pool.query('update app_users set role=$1 where id=$2', [role, rm[1]]); return json(res, 200, { ok: true, role }); }
    if (p === '/admin/api/messages' && req.method === 'GET') {
      if (!pool) return json(res, 200, { messages: [] });
      const rows = (await pool.query("select m.id, m.from_id, m.from_name, m.body, m.created, m.read, u.email from_email, t.name to_name from messages m left join app_users u on u.id=m.from_id left join app_users t on t.id=m.to_id where m.from_id<>'admin' order by m.id desc limit 200")).rows;
      return json(res, 200, { messages: rows });
    }
    if (p === '/admin/api/messages/reply' && req.method === 'POST') {
      const b = await readJson(req);
      const to = String(b.to || '').slice(0, 64);
      const body = String(b.body || '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').trim().slice(0, 1000);
      if (!to || !body) return json(res, 400, { error: 'missing fields' });
      const t = pool ? (await pool.query('select id from app_users where id=$1', [to])).rows[0] : null;
      if (!t) return json(res, 404, { error: 'no recipient' });
      await pool.query("insert into messages(from_id,from_name,to_id,body) values('admin','إدارة التطبيق',$1,$2)", [to, body]);
      await pool.query('update messages set read=true where to_id in (select id from app_users where role in ' + STAFF + ") and from_id=$1", [to]);
      return json(res, 200, { ok: true });
    }
    const um = p.match(/^\/admin\/api\/users\/([A-Za-z0-9_-]+)$/);
    if (um && req.method === 'DELETE') { if (pool) await pool.query('delete from app_users where id=$1', [um[1]]); return json(res, 200, { ok: true }); }
    return json(res, 404, { error: 'not found' });
  }

  // relay
  const m = p.match(/^\/p\/([^/]+)(\/.*)?$/);
  if (m) {
    const host = m[1];
    if (!ALLOWED.includes(host)) return send(res, 403, 'host not allowed');
    const target = 'https://' + host + (m[2] || '/') + url.search;
    const body = ['GET', 'HEAD'].includes(req.method) ? undefined : await readBody(req, 5e6);
    const headers = {};
    for (const h of ['content-type', 'authorization', 'accept']) if (req.headers[h]) headers[h] = req.headers[h];
    const r = await fetch(target, { method: req.method, headers, body });
    const buf = Buffer.from(await r.arrayBuffer());
    res.writeHead(r.status, { 'Content-Type': r.headers.get('content-type') || 'application/json' });
    return res.end(buf);
  }
  send(res, 404, 'not found');
}

const ADMIN_HTML = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>لوحة تحكم Temp Mail Generator</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#f4f5fb;color:#111;font-size:18px}header{background:#3f51b5;color:#fff;padding:12px 16px}main{padding:16px;max-width:900px;margin:auto}
nav{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px}nav button,button{font-size:18px;padding:10px 14px;border-radius:8px;border:1px solid #3f51b5;background:#fff;color:#3f51b5;cursor:pointer}nav button[aria-selected=true],button.p{background:#3f51b5;color:#fff}
button.d{border-color:#b00020;color:#b00020}section{background:#fff;border-radius:10px;padding:14px;margin-bottom:12px}label{display:block;margin:10px 0 4px;font-weight:600}input[type=text],input[type=password],input[type=number],input[type=datetime-local],textarea{width:100%;box-sizing:border-box;font-size:18px;padding:8px;border:1px solid #888;border-radius:6px}textarea{min-height:90px}
.row{display:flex;gap:8px;align-items:center;margin:6px 0;flex-wrap:wrap}.row input[type=text]{flex:1;min-width:140px}table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #ddd;padding:6px;text-align:start}#st{padding:8px;font-weight:600}</style></head><body>
<header><h1 style="margin:0;font-size:22px">لوحة تحكم Temp Mail Generator</h1></header><main>
<div id="st" role="status" aria-live="polite"></div>
<section id="login" hidden><h2>تسجيل الدخول</h2><label for="pw">كلمة المرور</label><input id="pw" type="password" autocomplete="current-password"><p><button class="p" id="go">دخول</button></p></section>
<div id="app" hidden><nav role="tablist" id="tabs"></nav><div id="view"></div></div></main>
<script>
const $=s=>document.querySelector(s);const st=m=>{$('#st').textContent=m};
async function api(path,opt){const r=await fetch(path,Object.assign({headers:{'Content-Type':'application/json'}},opt||{}));let j={};try{j=await r.json()}catch(e){}if(r.status===401&&path!=='/admin/login'){showLogin();throw new Error('auth')}if(!r.ok)throw new Error(j.error||('خطأ '+r.status));return j}
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const TABS=[['dash','الإحصائيات'],['ann','الإعلانات'],['cfg','الإعدادات عن بعد'],['mnt','وضع الصيانة'],['srv','الخادم'],['upd','التحديثات'],['usr','حسابات المستخدمين']];
function showLogin(){$('#app').hidden=true;$('#login').hidden=false;$('#pw').focus()}
function buildTabs(){$('#tabs').innerHTML=TABS.map(t=>'<button role="tab" aria-selected="false" data-t="'+t[0]+'">'+t[1]+'</button>').join('')+'<button id="out">خروج</button>';
document.querySelectorAll('#tabs [data-t]').forEach(b=>b.onclick=()=>open(b.dataset.t));$('#out').onclick=async()=>{await api('/admin/api/logout');showLogin()}}
async function open(t){document.querySelectorAll('#tabs [data-t]').forEach(b=>b.setAttribute('aria-selected',b.dataset.t===t));st('جاري التحميل');try{await VIEWS[t]();st('')}catch(e){if(e.message!=='auth')st(e.message)}}
const VIEWS={
async dash(){const s=await api('/admin/api/stats');$('#view').innerHTML='<section><h2>الإحصائيات (مجهولة الهوية)</h2><p>إجمالي التثبيتات: '+s.total+'</p><p>نشطون خلال 24 ساعة: '+s.active24h+'</p><p>نشطون خلال 7 أيام: '+s.active7d+'</p><p>المستخدمون المسجلون: '+(s.users||0)+'</p>'+(s.note?'<p>'+s.note+'</p>':'')+'<h3>حسب الإصدار</h3><table>'+(s.byVersion||[]).map(x=>'<tr><td>'+esc(x.v)+'</td><td>'+x.c+'</td></tr>').join('')+'</table><h3>حسب أندرويد</h3><table>'+(s.byAndroid||[]).map(x=>'<tr><td>'+esc(x.v)+'</td><td>'+x.c+'</td></tr>').join('')+'</table></section>'},
async ann(){const l=(await api('/admin/api/kv/announcements')).value||[];const h=l.map((a,i)=>'<section><strong>'+esc(a.title)+'</strong><p>'+esc(a.body)+'</p><p>'+(a.active!==false?'مفعل':'متوقف')+(a.expires?' حتى '+esc(a.expires):'')+'</p><button data-tg="'+i+'">'+(a.active!==false?'إيقاف':'تفعيل')+'</button> <button class="d" data-del="'+i+'">حذف</button></section>').join('');
$('#view').innerHTML='<section><h2>إعلان جديد</h2><label for="at">العنوان</label><input type="text" id="at"><label for="ab">النص</label><textarea id="ab"></textarea><label for="ae">ينتهي في (اختياري)</label><input type="datetime-local" id="ae"><p><button class="p" id="aa">نشر الإعلان</button></p></section><h2>الإعلانات الحالية</h2>'+(h||'<p>لا توجد إعلانات</p>');
const save=async v=>{await api('/admin/api/kv/announcements',{method:'PUT',body:JSON.stringify({value:v})});st('تم الحفظ');open('ann')};
$('#aa').onclick=()=>{if(!$('#at').value.trim())return st('اكتب العنوان');l.unshift({id:Date.now().toString(36),title:$('#at').value.trim(),body:$('#ab').value,active:true,expires:$('#ae').value?new Date($('#ae').value).toISOString():null,created:new Date().toISOString()});save(l)};
document.querySelectorAll('[data-tg]').forEach(b=>b.onclick=()=>{const a=l[b.dataset.tg];a.active=a.active===false;save(l)});document.querySelectorAll('[data-del]').forEach(b=>b.onclick=()=>{l.splice(b.dataset.del,1);save(l)})},
async cfg(){const c=(await api('/admin/api/kv/config')).value||{features:{},texts:{}};c.features=c.features||{};c.texts=c.texts||{};
const fr=Object.keys(c.features).map(k=>'<div class="row"><label style="margin:0;min-width:160px">'+esc(k)+'<input type="checkbox" data-f="'+esc(k)+'" '+(c.features[k]?'checked':'')+'></label><button class="d" data-df="'+esc(k)+'">حذف</button></div>').join('');
const tr=Object.keys(c.texts).map(k=>'<div><label for="t_'+esc(k)+'">'+esc(k)+'</label><textarea id="t_'+esc(k)+'" data-t="'+esc(k)+'">'+esc(c.texts[k])+'</textarea><button class="d" data-dt="'+esc(k)+'">حذف</button></div>').join('');
$('#view').innerHTML='<section><h2>الميزات (تشغيل وإيقاف لكل ميزة)</h2>'+(fr||'<p>لا توجد ميزات</p>')+'<div class="row"><input type="text" id="nf" aria-label="اسم ميزة جديدة" placeholder="اسم الميزة مثل custom_names"><button id="af">إضافة ميزة</button></div></section><section><h2>النصوص والأقسام</h2><p>مفاتيح مقترحة: about, terms, guide, home_notice</p>'+(tr||'<p>لا توجد نصوص</p>')+'<div class="row"><input type="text" id="nt" aria-label="مفتاح نص جديد" placeholder="مفتاح النص"><button id="at2">إضافة نص</button></div></section><p><button class="p" id="sv">حفظ كل التغييرات</button></p>';
const read=()=>{document.querySelectorAll('[data-f]').forEach(i=>c.features[i.dataset.f]=i.checked);document.querySelectorAll('textarea[data-t]').forEach(i=>c.texts[i.dataset.t]=i.value)};
const save=async()=>{read();await api('/admin/api/kv/config',{method:'PUT',body:JSON.stringify({value:c})});st('تم الحفظ');open('cfg')};
$('#sv').onclick=save;$('#af').onclick=()=>{const k=$('#nf').value.trim();if(!/^[a-z0-9_]{2,40}$/.test(k))return st('اسم الميزة: أحرف إنجليزية صغيرة وأرقام وشرطة سفلية');read();c.features[k]=true;save()};
$('#at2').onclick=()=>{const k=$('#nt').value.trim();if(!/^[a-z0-9_]{2,40}$/.test(k))return st('المفتاح: أحرف إنجليزية صغيرة وأرقام وشرطة سفلية');read();c.texts[k]='';save()};
document.querySelectorAll('[data-df]').forEach(b=>b.onclick=()=>{read();delete c.features[b.dataset.df];save()});document.querySelectorAll('[data-dt]').forEach(b=>b.onclick=()=>{read();delete c.texts[b.dataset.dt];save()})},
async mnt(){const m=(await api('/admin/api/kv/maintenance')).value||{on:false,message:''};$('#view').innerHTML='<section><h2>وضع الصيانة</h2><label><input type="checkbox" id="mo" '+(m.on?'checked':'')+'> تفعيل وضع الصيانة (يظهر للمستخدمين رسالة بدل التطبيق)</label><label for="mm">رسالة الصيانة</label><textarea id="mm">'+esc(m.message)+'</textarea><p><button class="p" id="ms">حفظ</button></p></section>';$('#ms').onclick=async()=>{await api('/admin/api/kv/maintenance',{method:'PUT',body:JSON.stringify({value:{on:$('#mo').checked,message:$('#mm').value}})});st('تم الحفظ')}},
async srv(){const d=await api('/admin/api/server');const m=d.relay||d.kv||{state:'unknown',message:''};const N={running:'يعمل',stopped:'متوقف',restarting:'إعادة تشغيل',updating:'قيد التحديث',unknown:'غير معروف'};$('#view').innerHTML='<section><h2>التحكم بالخادم</h2><p>الحالة الحالية: <strong>'+(N[m.state]||m.state)+'</strong></p><p>هذه الأزرار تنفذ الأمر فعليا على الخادم عبر وسيط التحكم وتزامن التنبيه الذي يراه المستخدمون: الإيقاف يظهر متوقف، النشر يظهر قيد التحديث، والتشغيل يخفي التنبيه.</p><label for="sm">رسالة اختيارية للمستخدمين</label><textarea id="sm">'+esc((d.kv&&d.kv.message)||'')+'</textarea><label for="sd">مهلة قبل التنفيذ بالثواني (صفر = فوري، حتى 300)</label><input type="number" id="sd" min="0" max="300" value="30"><label for="si">كل كم ثانية يتكرر التنبيه الصوتي (5 إلى 60)</label><input type="number" id="si" min="5" max="60" value="10"><p><button class="p" data-s="stopped">إيقاف الخادم</button> <button class="p" data-s="restarting">إعادة تشغيل الخادم</button> <button class="p" data-s="updating">تحديث الخادم</button> <button class="p" data-s="running">تشغيل الخادم</button></p></section>';document.querySelectorAll('#view [data-s]').forEach(b=>b.onclick=async()=>{const r=await api('/admin/api/server',{method:'POST',body:JSON.stringify({state:b.dataset.s,message:$('#sm').value,delaySeconds:+$('#sd').value||0,intervalSec:+$('#si').value||10})});st(r.scheduled?'تمت جدولة الأمر بعد '+$('#sd').value+' ثانية مع عد تنازلي':'تم حفظ التنبيه فقط، تعذر الوصول لوسيط التحكم');open('srv')})},
async upd(){const u=(await api('/admin/api/kv/update')).value||{versionCode:0,versionName:'',notes:'',apk:[],minVersion:0};$('#view').innerHTML='<section><h2>إدارة التحديثات</h2><p>ارفع ملف APK في مستودع GitHub ثم ضع الرابط هنا. التحديث يصل للتطبيق من زر التحقق من التحديثات.</p><label for="uc">رقم الإصدار (versionCode)</label><input type="number" id="uc" value="'+(u.versionCode||0)+'"><label for="un">اسم الإصدار</label><input type="text" id="un" value="'+esc(u.versionName)+'"><label for="uo">ملاحظات التحديث</label><textarea id="uo">'+esc(u.notes)+'</textarea><label for="ua">روابط APK (رابط في كل سطر)</label><textarea id="ua">'+esc((u.apk||[]).join('\\n'))+'</textarea><label for="um">أدنى إصدار مسموح (إجباري: أي إصدار أقل منه يجبر على التحديث، صفر لإيقافه)</label><input type="number" id="um" value="'+(u.minVersion||0)+'"><p><button class="p" id="us">نشر التحديث</button></p></section>';
$('#us').onclick=async()=>{const apk=$('#ua').value.split('\\n').map(s=>s.trim()).filter(Boolean);if(!apk.length)return st('أضف رابط APK واحد على الأقل');await api('/admin/api/kv/update',{method:'PUT',body:JSON.stringify({value:{versionCode:+$('#uc').value,versionName:$('#un').value,notes:$('#uo').value,apk:apk,minVersion:+$('#um').value||0}})});st('تم نشر التحديث')}},
async usr(){const l=(await api('/admin/api/users')).users;const NL=String.fromCharCode(10);$('#view').innerHTML='<section><h2>حسابات المستخدمين</h2><p>اختر حسابا لفتح خياراته. تظهر بيانات الملف الشخصي فقط ولا يوجد أي وصول للبريد.</p>'+(l.length?l.map((u,i)=>'<p><button data-i="'+i+'">'+esc(u.name||'بدون اسم')+' - '+esc(u.email)+' - '+(u.role==='developer'?'مطور':'مستخدم')+'</button></p>').join(''):'<p>لا يوجد مستخدمون مسجلون بعد</p>')+'</section><section id="ud" tabindex="-1"></section>';
const info=u=>['الاسم: '+(u.name||''),'البريد: '+(u.email||''),'الصورة: '+(u.photo||'لا يوجد'),'الرتبة: '+(u.role==='developer'?'مطور':'مستخدم'),'المعرف: '+u.id,'طريقة الدخول: '+(u.provider||''),'تاريخ التسجيل: '+(u.created||''),'آخر دخول: '+(u.last_login||''),'معرف التثبيت: '+(u.install_id||'غير معروف'),'إصدار التطبيق: '+(u.app_version||'غير معروف')].join(NL);
document.querySelectorAll('[data-i]').forEach(b=>b.onclick=()=>{const u=l[+b.dataset.i];const d=$('#ud');d.innerHTML='<h3>خيارات: '+esc(u.name||u.email)+'</h3><pre id="inf" style="white-space:pre-wrap">'+esc(info(u))+'</pre><p><button id="cp">نسخ كل المعلومات</button> <button id="ex">تصدير ملف txt</button> <button id="rl">'+(u.role==='developer'?'إرجاع إلى مستخدم':'ترقية إلى مطور')+'</button> <button class="d" id="dl">حذف الحساب</button></p>';d.focus();st('تم فتح خيارات الحساب');
$('#cp').onclick=async()=>{try{await navigator.clipboard.writeText(info(u));st('تم نسخ المعلومات')}catch(e){st('تعذر النسخ')}};
$('#ex').onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([info(u)],{type:'text/plain;charset=utf-8'}));a.download='user-'+u.id+'.txt';a.click();st('تم تصدير الملف')};
$('#rl').onclick=async()=>{await api('/admin/api/users/'+u.id+'/role',{method:'PUT',body:JSON.stringify({role:u.role==='developer'?'user':'developer'})});st('تم تغيير الرتبة');open('usr')};
$('#dl').onclick=async()=>{if(!confirm('حذف سجل هذا المستخدم نهائيا؟'))return;await api('/admin/api/users/'+u.id,{method:'DELETE'});st('تم الحذف');open('usr')}})}};
async function start(){try{await api('/admin/api/db');$('#login').hidden=true;$('#app').hidden=false;buildTabs();open('dash')}catch(e){showLogin()}}
$('#go').onclick=async()=>{try{await api('/admin/login',{method:'POST',body:JSON.stringify({password:$('#pw').value})});$('#pw').value='';start()}catch(e){st(e.message)}};
$('#pw').onkeydown=e=>{if(e.key==='Enter')$('#go').click()};start();
</script></body></html>`;

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => { try { send(res, 502, 'error: ' + e.message); } catch (x) {} });
});
initDb().catch((e) => console.log('db init failed', e.message)).finally(() => server.listen(PORT, () => console.log('hub listening on ' + PORT + ', db=' + !!pool)));
