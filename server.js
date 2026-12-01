const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === 'production';
if (PROD && !process.env.JWT_SECRET) throw new Error('JWT_SECRET wajib diisi di mode production');
const SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const SECURE = process.env.COOKIE_SECURE ? process.env.COOKIE_SECURE === 'true' : PROD;

const dbPath = process.env.DB_PATH || path.join(__dirname, 'data', 'dompetku.db');
fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  hash TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS items (
  id TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  data TEXT NOT NULL,
  updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, id)
);
CREATE INDEX IF NOT EXISTS items_user_kind ON items (user_id, kind);
`);

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
  });
  next();
});

// pembatas percobaan login/daftar: 10 kali per 15 menit per IP
const hits = new Map();
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (v.every(t => now - t > 9e5)) hits.delete(k); }, 6e5).unref();
function limit(req, res, next) {
  const now = Date.now();
  const a = (hits.get(req.ip) || []).filter(t => now - t < 9e5);
  if (a.length >= 10) return res.status(429).json({ error: 'Terlalu banyak percobaan. Coba lagi dalam 15 menit.' });
  a.push(now); hits.set(req.ip, a); next();
}

const issue = (res, uid) => res.cookie('token', jwt.sign({ uid }, SECRET, { expiresIn: '30d' }), {
  httpOnly: true, sameSite: 'lax', secure: SECURE, maxAge: 30 * 864e5
});
function auth(req, res, next) {
  try {
    const { uid } = jwt.verify(req.cookies.token, SECRET);
    const u = db.prepare('SELECT id, email FROM users WHERE id = ?').get(uid);
    if (!u) throw new Error('no user');
    req.user = u; next();
  } catch (e) { res.status(401).json({ error: 'Silakan masuk dulu.' }); }
}

const validEmail = e => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
app.post('/api/register', limit, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = req.body.password;
  if (!validEmail(email)) return res.status(400).json({ error: 'Email tidak valid.' });
  if (typeof pw !== 'string' || pw.length < 8 || pw.length > 72) return res.status(400).json({ error: 'Kata sandi 8 sampai 72 karakter.' });
  if (db.prepare('SELECT 1 FROM users WHERE email = ?').get(email)) return res.status(409).json({ error: 'Email sudah terdaftar.' });
  const r = db.prepare('INSERT INTO users (email, hash) VALUES (?, ?)').run(email, bcrypt.hashSync(pw, 12));
  issue(res, r.lastInsertRowid);
  res.json({ user: { email } });
});
app.post('/api/login', limit, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = req.body.password;
  const u = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  // bandingkan hash walau user tidak ada, agar waktu respons seragam
  const ok = bcrypt.compareSync(typeof pw === 'string' ? pw : '', u ? u.hash : '$2a$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidi');
  if (!u || !ok) return res.status(401).json({ error: 'Email atau kata sandi salah.' });
  issue(res, u.id);
  res.json({ user: { email: u.email } });
});
app.post('/api/logout', (req, res) => { res.clearCookie('token'); res.json({ ok: true }); });
app.get('/api/me', auth, (req, res) => res.json({ user: { email: req.user.email } }));

// validasi dan pembersihan data tiap jenis item
const num = v => { v = Number(v); return Number.isFinite(v) && Math.abs(v) < 1e13 ? v : null; };
const str = (v, n = 100) => String(v == null ? '' : v).trim().slice(0, n);
const dt = v => /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : '';
function clean(b) {
  const kind = b && b.kind;
  if (kind === 'tx') {
    const type = ['income', 'expense', 'saving'].includes(b.type) ? b.type : null;
    const amount = num(b.amount), date = dt(b.date);
    if (!type || amount === null || amount === 0 || !date) return null;
    if (type !== 'saving' && amount < 0) return null;
    const o = { kind, type, amount, date };
    if (type === 'saving') { o.goalId = str(b.goalId, 64); o.goalName = str(b.goalName); }
    else { o.label = str(b.label); o.category = str(b.category, 50); }
    return o;
  }
  if (kind === 'goal') {
    const target = num(b.target);
    if (!str(b.name) || !(target > 0)) return null;
    return { kind, name: str(b.name), target, deadline: dt(b.deadline) };
  }
  if (kind === 'budget') {
    const amount = num(b.amount);
    return amount !== null && amount >= 0 ? { kind, amount } : null;
  }
  return null;
}

app.get('/api/items', auth, (req, res) => {
  const rows = db.prepare('SELECT id, data FROM items WHERE user_id = ?').all(req.user.id);
  res.json({ items: rows.map(r => ({ id: r.id, ...JSON.parse(r.data) })) });
});
app.post('/api/items', auth, (req, res) => {
  const o = clean(req.body);
  if (!o || o.kind === 'budget') return res.status(400).json({ error: 'Data tidak valid.' });
  const id = crypto.randomUUID();
  db.prepare('INSERT INTO items (id, user_id, kind, data) VALUES (?, ?, ?, ?)').run(id, req.user.id, o.kind, JSON.stringify(o));
  res.json({ id });
});
app.put('/api/items/:id', auth, (req, res) => {
  const o = clean(req.body);
  if (!o) return res.status(400).json({ error: 'Data tidak valid.' });
  const id = o.kind === 'budget' ? 'budget' : req.params.id;
  if (o.kind === 'budget' && req.params.id !== 'budget') return res.status(400).json({ error: 'Data tidak valid.' });
  const old = db.prepare('SELECT kind FROM items WHERE user_id = ? AND id = ?').get(req.user.id, id);
  if (old && old.kind !== o.kind) return res.status(400).json({ error: 'Jenis data tidak cocok.' });
  if (!old && o.kind !== 'budget') return res.status(404).json({ error: 'Data tidak ditemukan.' });
  db.prepare(`INSERT INTO items (id, user_id, kind, data) VALUES (?, ?, ?, ?)
    ON CONFLICT (user_id, id) DO UPDATE SET data = excluded.data, updated_at = CURRENT_TIMESTAMP`)
    .run(id, req.user.id, o.kind, JSON.stringify(o));
  res.json({ id });
});
app.delete('/api/items/:id', auth, (req, res) => {
  const row = db.prepare('SELECT kind FROM items WHERE user_id = ? AND id = ?').get(req.user.id, req.params.id);
  if (!row) return res.status(404).json({ error: 'Data tidak ditemukan.' });
  db.transaction(() => {
    if (row.kind === 'goal') // hapus juga setoran milik target ini
      db.prepare("DELETE FROM items WHERE user_id = ? AND kind = 'tx' AND json_extract(data, '$.goalId') = ?").run(req.user.id, req.params.id);
    db.prepare('DELETE FROM items WHERE user_id = ? AND id = ?').run(req.user.id, req.params.id);
  })();
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => res.status(400).json({ error: 'Permintaan tidak valid.' }));
app.listen(PORT, () => console.log('Dompetku berjalan di http://localhost:' + PORT));