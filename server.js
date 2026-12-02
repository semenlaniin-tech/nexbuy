// server.js — NexBuy backend (Turso + Vercel Blob)
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const { run, get, all, tx } = require('./db');

const app = express();
app.set("trust proxy", 1);
const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';
const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD = NODE_ENV === 'production';
const USE_BLOB = Boolean(process.env.BLOB_READ_WRITE_TOKEN);
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!USE_BLOB) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

/* ============ middleware ============ */
app.use(cors({
  origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(',').map(s => s.trim()) : true,
  credentials: false,
}));
app.use(express.json({ limit: '1mb' }));
if (!USE_BLOB) app.use('/uploads', express.static(UPLOAD_DIR, { maxAge: '1d' }));
app.use(express.static(path.join(__dirname, 'public')));

/* ============ ошибки + обёртки ============ */
class HttpError extends Error {
  constructor(code, msg) { super(msg); this.code = code; }
}
const fail = (code, msg) => { throw new HttpError(code, msg); };
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/* ============ загрузка файлов ============ */
const ALLOWED_MIME = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 3 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (!ALLOWED_MIME.includes(file.mimetype)) return cb(new Error('Только изображения (jpeg/png/webp/gif)'));
    cb(null, true);
  },
});

async function saveUpload(file, prefix) {
  const rawExt = (path.extname(file.originalname) || '.jpg').toLowerCase();
  const safeExt = ['.jpg', '.jpeg', '.png', '.webp', '.gif'].includes(rawExt) ? rawExt : '.jpg';
  const filename = `${Date.now()}-${crypto.randomBytes(4).toString('hex')}${safeExt}`;
  if (USE_BLOB) {
    const { put } = require('@vercel/blob');
    const blob = await put(`${prefix}/${filename}`, file.buffer, {
      access: 'public',
      contentType: file.mimetype,
      addRandomSuffix: false,
    });
    return blob.url;
  }
  fs.writeFileSync(path.join(UPLOAD_DIR, filename), file.buffer);
  return `/uploads/${filename}`;
}

/* ============ JWT ============ */
const signToken = (u) => jwt.sign({ id: u.id, username: u.username }, JWT_SECRET, { expiresIn: '30d' });

function authRequired(req, res, next) {
  const header = req.headers.authorization || '';
  const m = header.match(/^Bearer\s+(.+)$/i);
  if (!m) return res.status(401).json({ error: 'Требуется авторизация' });
  try {
    const payload = jwt.verify(m[1], JWT_SECRET);
    req.user = { id: Number(payload.id), username: payload.username };
    next();
  } catch {
    res.status(401).json({ error: 'Недействительный токен' });
  }
}

const requireRole = (...roles) => async (req, res, next) => {
  const row = await get("SELECT role FROM users WHERE id = ?", [req.user.id]);
  const role = (row && row.role) || "user";
  if (!roles.includes(role)) return res.status(403).json({ error: "Недостаточно прав" });
  req.user.role = role;
  next();
};
const staffRequired = requireRole("admin", "owner");
const ownerRequired = requireRole("owner");

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Слишком много попыток, попробуйте позже' },
});

/* ============ initDb (кэшированный) ============ */
let dbReady = null;

async function initDb() {
  await run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    balance INTEGER NOT NULL DEFAULT 0,
    avatar TEXT,
    telegram_id TEXT,
    tg_connect_code TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  await run(`CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    price INTEGER NOT NULL,
    description TEXT,
    category TEXT,
    image TEXT,
    seller_id INTEGER NOT NULL REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'active',
    stock INTEGER NOT NULL DEFAULT 1,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  await run(`CREATE TABLE IF NOT EXISTS deals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id),
    buyer_id INTEGER NOT NULL REFERENCES users(id),
    seller_id INTEGER NOT NULL REFERENCES users(id),
    price INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'held',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  await run(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deal_id INTEGER NOT NULL REFERENCES deals(id),
    sender_id INTEGER NOT NULL REFERENCES users(id),
    text TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  await run(`CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    amount INTEGER NOT NULL,
    type TEXT NOT NULL,
    note TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  await run(`CREATE TABLE IF NOT EXISTS support_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    text TEXT NOT NULL,
    from_support INTEGER NOT NULL DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )`);
  const pc = await all(`PRAGMA table_info(products)`);
  if (!pc.some((c) => c.name === 'stock'))
    await run(`ALTER TABLE products ADD COLUMN stock INTEGER NOT NULL DEFAULT 1`);
  await run(`CREATE INDEX IF NOT EXISTS idx_products_status ON products(status)`);
  await run(`CREATE INDEX IF NOT EXISTS idx_products_seller ON products(seller_id)`);
  await run(`CREATE INDEX IF NOT EXISTS idx_deals_buyer ON deals(buyer_id)`);
  await run(`CREATE INDEX IF NOT EXISTS idx_deals_seller ON deals(seller_id)`);
  await run(`CREATE INDEX IF NOT EXISTS idx_messages_deal ON messages(deal_id)`);
  await run(`CREATE INDEX IF NOT EXISTS idx_tx_user ON transactions(user_id)`);
}

function ensureDb() {
  if (!dbReady) dbReady = initDb().catch((e) => { dbReady = null; throw e; });
  return dbReady;
}

app.use(wrap(async (_req, _res, next) => { await ensureDb(); next(); }));

/* ===== КОНЕЦ ЧАСТИ 1 ===== */
/* ============ AUTH ============ */
app.post('/api/register', authLimiter, wrap(async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || !/^[a-zA-Z0-9_.-]{3,20}$/.test(username))
    fail(400, 'Логин: 3-20 символов, латиница/цифры/_ . -');
  if (typeof password !== 'string' || password.length < 6 || password.length > 100)
    fail(400, 'Пароль минимум 6 символов');
  const exists = await get('SELECT id FROM users WHERE username = ?', [username]);
  if (exists) fail(409, 'Этот логин уже занят');
  const hash = await bcrypt.hash(password, 10);
  const r = await run('INSERT INTO users (username, password_hash, balance) VALUES (?, ?, 0)', [username, hash]);
  const user = { id: r.lastID, username };
  res.json({ token: signToken(user), user: { ...user, balance: 0, avatar: null } });
}));

app.post('/api/login', authLimiter, wrap(async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string')
    fail(400, 'Нужны логин и пароль');
  const u = await get('SELECT * FROM users WHERE username = ?', [username]);
  if (!u) fail(401, 'Неверный логин или пароль');
  const ok = await bcrypt.compare(password, u.password_hash);
  if (!ok) fail(401, 'Неверный логин или пароль');
  res.json({
    token: signToken(u),
    user: { id: u.id, username: u.username, balance: u.balance, avatar: u.avatar, role: u.role || "user" },
  });
}));

app.get('/api/me', authRequired, wrap(async (req, res) => {
  const u = await get('SELECT id, username, balance, avatar, telegram_id, role FROM users WHERE id = ?', [req.user.id]);
  if (!u) fail(401, 'Пользователь не найден');
  res.json({ user: u });
}));

app.post('/api/me/avatar', authRequired, upload.single('avatar'), wrap(async (req, res) => {
  if (!req.file) fail(400, 'Файл не передан');
  const url = await saveUpload(req.file, 'avatars');
  await run('UPDATE users SET avatar = ? WHERE id = ?', [url, req.user.id]);
  res.json({ avatar: url });
}));

/* ============ PRODUCTS ============ */
const CATEGORIES = ['gift', 'skins', 'accounts', 'robux', 'currency'];

app.get('/api/products', wrap(async (req, res) => {
  const q = (req.query.q || '').toString().trim();
  const category = (req.query.category || '').toString().trim();
  const params = [];
  let sql = `SELECT p.id, p.title, p.price, p.description, p.category, p.image, p.stock,
                    p.seller_id, p.created_at, u.username AS seller
             FROM products p
             JOIN users u ON u.id = p.seller_id
             WHERE p.status = 'active'`;
  if (q) { sql += ' AND p.title LIKE ?'; params.push(`%${q}%`); }
  if (category && category !== 'all') { sql += ' AND p.category = ?'; params.push(category); }
  sql += ' ORDER BY p.id DESC LIMIT 100';
  res.json({ products: await all(sql, params) });
}));

app.get('/api/products/:id', wrap(async (req, res) => {
  const p = await get(
    `SELECT p.*, u.username AS seller FROM products p
     JOIN users u ON u.id = p.seller_id WHERE p.id = ?`,
    [Number(req.params.id)]
  );
  if (!p) fail(404, 'Товар не найден');
  res.json({ product: p });
}));

app.get('/api/my/products', authRequired, wrap(async (req, res) => {
  const rows = await all(
    'SELECT * FROM products WHERE seller_id = ? ORDER BY id DESC',
    [req.user.id]
  );
  res.json({ products: rows });
}));

app.post('/api/products', authRequired, upload.single('image'), wrap(async (req, res) => {
  if (await isBlocked(req.user.id)) fail(403, 'Аккаунт заблокирован');
  const { title, price, description, category, stock } = req.body || {};
  if (typeof title !== 'string' || title.trim().length < 3 || title.trim().length > 100)
    fail(400, 'Название 3-100 символов');
  const priceNum = Number(price);
  if (!Number.isFinite(priceNum) || priceNum < 1 || priceNum > 10_000_000)
    fail(400, 'Цена от 1 до 10 000 000');
  if (category && !CATEGORIES.includes(category))
    fail(400, 'Неизвестная категория');
  const stockNum = Math.round(Number(stock === undefined || stock === '' ? 1 : stock));
  if (!Number.isInteger(stockNum) || stockNum < 1 || stockNum > 1000)
    fail(400, 'Количество от 1 до 1000');
  if (!req.file) fail(400, 'Добавьте фото товара');
  const imageUrl = await saveUpload(req.file, 'products');
  const r = await run(
    `INSERT INTO products (title, price, description, category, image, seller_id, status, stock)
     VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`,
    [title.trim(), Math.round(priceNum), (description || '').toString().slice(0, 2000), category || 'gift', imageUrl, req.user.id, stockNum]
  );
  res.json({ id: r.lastID });
}));

/* ============ BUY (escrow) ============ */
app.post('/api/products/:id/buy', authRequired, wrap(async (req, res) => {
  if (await isBlocked(req.user.id)) fail(403, 'Аккаунт заблокирован');
  const productId = Number(req.params.id);
  if (!Number.isInteger(productId) || productId <= 0) fail(400, 'Некорректный товар');

  const p = await get('SELECT * FROM products WHERE id = ?', [productId]);
  if (!p) fail(404, 'Товар не найден');
  if (p.status !== 'active') fail(409, 'Товар уже продан');
  if (Number(p.stock || 0) < 1) fail(409, 'Товар распродан');
  if (p.seller_id === req.user.id) fail(400, 'Нельзя купить собственный товар');

  /* 1. Занять единицу товара — атомарно */
  const claim = await run(
    `UPDATE products SET stock = stock - 1,
            status = CASE WHEN stock - 1 <= 0 THEN 'sold' ELSE 'active' END
     WHERE id = ? AND status = 'active' AND stock > 0`,
    [p.id]
  );
  if (claim.changes !== 1) fail(409, 'Товар только что куплен другим пользователем');

  /* 2. Списать деньги — атомарно; при неудаче вернуть товар */
  const debit = await run(
    `UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?`,
    [p.price, req.user.id, p.price]
  );
  if (debit.changes !== 1) {
    await run(`UPDATE products SET stock = stock + 1, status = 'active' WHERE id = ?`, [p.id]).catch(() => {});
    fail(400, 'Недостаточно средств');
  }

  /* 3. Создать сделку и историю; при сбое вернуть деньги и товар */
  let dealId = null;
  try {
    const deal = await run(
      `INSERT INTO deals (product_id, buyer_id, seller_id, price, status)
       VALUES (?, ?, ?, ?, 'held')`,
      [p.id, req.user.id, p.seller_id, p.price]
    );
    dealId = deal.lastID;
    await run(
      `INSERT INTO transactions (user_id, amount, type, note)
       VALUES (?, ?, 'purchase', ?)`,
      [req.user.id, -p.price, `Покупка «${p.title}»`]
    );
  } catch (e) {
    if (dealId) await run('DELETE FROM deals WHERE id = ?', [dealId]).catch(() => {});
    await run('UPDATE users SET balance = balance + ? WHERE id = ?', [p.price, req.user.id]).catch(() => {});
    await run(`UPDATE products SET stock = stock + 1, status = 'active' WHERE id = ?`, [p.id]).catch(() => {});
    throw e;
  }

  res.json({ success: true, dealId, price: p.price, title: p.title, seller_id: p.seller_id });
}));
/* ===== КОНЕЦ ЧАСТИ 2 ===== */
/* ============ DEALS ============ */
async function loadDealForUser(dealId, userId) {
  const d = await get(
    `SELECT d.*, p.title, p.image, p.description,
            ub.username AS buyer, us.username AS seller
     FROM deals d
     JOIN products p ON p.id = d.product_id
     JOIN users ub ON ub.id = d.buyer_id
     JOIN users us ON us.id = d.seller_id
     WHERE d.id = ?`,
    [dealId]
  );
  if (!d) fail(404, 'Сделка не найдена');
  if (d.buyer_id !== userId && d.seller_id !== userId) fail(403, 'Нет доступа к сделке');
  return d;
}

app.get('/api/deals', authRequired, wrap(async (req, res) => {
  const rows = await all(
    `SELECT d.*, p.title, p.image,
            ub.username AS buyer, us.username AS seller
     FROM deals d
     JOIN products p ON p.id = d.product_id
     JOIN users ub ON ub.id = d.buyer_id
     JOIN users us ON us.id = d.seller_id
     WHERE d.buyer_id = ? OR d.seller_id = ?
     ORDER BY d.id DESC LIMIT 200`,
    [req.user.id, req.user.id]
  );
  res.json({ deals: rows });
}));

app.get('/api/deals/:id', authRequired, wrap(async (req, res) => {
  const d = await loadDealForUser(Number(req.params.id), req.user.id);
  res.json({ deal: d, role: d.buyer_id === req.user.id ? 'buyer' : 'seller' });
}));

/* Подтверждение (идемпотентное!) — только покупатель, только один раз */
app.post('/api/deals/:id/confirm', authRequired, wrap(async (req, res) => {
  const dealId = Number(req.params.id);
  const result = await tx(async () => {
    const d = await get('SELECT * FROM deals WHERE id = ?', [dealId]);
    if (!d) fail(404, 'Сделка не найдена');
    if (d.buyer_id !== req.user.id) fail(403, 'Подтвердить может только покупатель');
    /* атомарно: только held → completed; при повторе ничего не зачислится */
    const claim = await run(
      `UPDATE deals SET status = 'completed' WHERE id = ? AND status = 'held'`,
      [d.id]
    );
    if (claim.changes !== 1) {
      /* уже completed или disputed — просто вернуть состояние, без начисления */
      const fresh = await get('SELECT * FROM deals WHERE id = ?', [d.id]);
      return { deal: fresh, released: false };
    }
    await run('UPDATE users SET balance = balance + ? WHERE id = ?', [d.price, d.seller_id]);
    await run(
      `INSERT INTO transactions (user_id, amount, type, note)
       VALUES (?, ?, 'escrow_release', ?)`,
      [d.seller_id, d.price, `Завершение сделки #${d.id}`]
    );
    return { deal: { ...d, status: 'completed' }, released: true };
  });
  res.json({ success: true, ...result });
}));

/* Жалоба — переводит held → disputed, замораживает средства */
app.post('/api/deals/:id/report', authRequired, wrap(async (req, res) => {
  const dealId = Number(req.params.id);
  const reason = (req.body?.reason || req.body?.text || '').toString().trim().slice(0, 1000);
  await tx(async () => {
    const d = await get('SELECT * FROM deals WHERE id = ?', [dealId]);
    if (!d) fail(404, 'Сделка не найдена');
    if (d.buyer_id !== req.user.id && d.seller_id !== req.user.id)
      fail(403, 'Нет доступа к сделке');
    const claim = await run(
      `UPDATE deals SET status = 'disputed' WHERE id = ? AND status = 'held'`,
      [d.id]
    );
    if (claim.changes !== 1) fail(409, 'Сделка уже завершена или в споре');
    await run(
      `INSERT INTO support_messages (user_id, text, from_support) VALUES (?, ?, 1)`,
      [req.user.id, `Открыт спор по сделке #${d.id}. ${reason || 'Средства заморожены до выяснения.'}`]
    );
  });
  res.json({ success: true });
}));

/* ============ MESSAGES ============ */
app.get('/api/deals/:id/messages', authRequired, wrap(async (req, res) => {
  const dealId = Number(req.params.id);
  await loadDealForUser(dealId, req.user.id);
  const rows = await all(
    `SELECT m.id, m.deal_id, m.sender_id, m.text, m.created_at, u.username AS sender
     FROM messages m JOIN users u ON u.id = m.sender_id
     WHERE m.deal_id = ? ORDER BY m.id ASC LIMIT 500`,
    [dealId]
  );
  res.json({ messages: rows });
}));

app.post('/api/deals/:id/messages', authRequired, wrap(async (req, res) => {
  const dealId = Number(req.params.id);
  const d = await loadDealForUser(dealId, req.user.id);
  if (d.status !== 'held' && d.status !== 'disputed')
    fail(409, 'Чат недоступен для закрытой сделки');
  const text = (req.body?.text || '').toString().trim();
  if (!text || text.length > 2000) fail(400, 'Сообщение 1-2000 символов');
  const r = await run(
    'INSERT INTO messages (deal_id, sender_id, text) VALUES (?, ?, ?)',
    [dealId, req.user.id, text]
  );
  res.json({ id: r.lastID });
}));

/* ============ MONEY ============ */
app.post('/api/deposit', authRequired, wrap(async (req, res) => {
  if (IS_PROD) fail(403, 'Пополнение отключено в продакшене');
  const amount = Math.round(Number(req.body?.amount));
  if (!Number.isFinite(amount) || amount < 1 || amount > 100_000)
    fail(400, 'Сумма от 1 до 100 000');
  await tx(async () => {
    await run('UPDATE users SET balance = balance + ? WHERE id = ?', [amount, req.user.id]);
    await run(
      `INSERT INTO transactions (user_id, amount, type, note)
       VALUES (?, ?, 'deposit', 'Пополнение (dev)')`,
      [req.user.id, amount]
    );
  });
  const u = await get('SELECT balance FROM users WHERE id = ?', [req.user.id]);
  res.json({ success: true, balance: u.balance });
}));

app.get('/api/history', authRequired, wrap(async (req, res) => {
  const rows = await all(
    `SELECT id, amount, type, note, created_at FROM transactions
     WHERE user_id = ? ORDER BY id DESC LIMIT 200`,
    [req.user.id]
  );
  res.json({ history: rows });
}));

/* ============ SUPPORT ============ */
app.get('/api/support/messages', authRequired, wrap(async (req, res) => {
  const rows = await all(
    "SELECT id, CASE WHEN is_hidden = 1 THEN 'Сообщение скрыто модератором' ELSE text END AS text, from_support, created_at FROM support_messages WHERE user_id = ? ORDER BY id ASC LIMIT 500",
    [req.user.id]
  );
  res.json({ messages: rows });
}));

app.post('/api/support/messages', authRequired, wrap(async (req, res) => {
  if (await isBlocked(req.user.id)) fail(403, 'Аккаунт заблокирован');
  const text = (req.body?.text || '').toString().trim();
  if (!text || text.length > 2000) fail(400, 'Сообщение 1-2000 символов');
  const r = await run(
    'INSERT INTO support_messages (user_id, text, from_support) VALUES (?, ?, 0)',
    [req.user.id, text]
  );
  res.json({ id: r.lastID });
}));

/* ============ SUPPORT: STAFF ============ */
app.get('/api/support/threads', authRequired, staffRequired, wrap(async (req, res) => {
  const rows = await all(
    'SELECT m.user_id, u.username, MAX(m.created_at) AS last_at, ' +
    'SUM(CASE WHEN m.from_support = 0 AND m.read_by_staff = 0 THEN 1 ELSE 0 END) AS unread, ' +
    '(SELECT text FROM support_messages x WHERE x.user_id = m.user_id ORDER BY x.id DESC LIMIT 1) AS last_text ' +
    'FROM support_messages m JOIN users u ON u.id = m.user_id ' +
    'GROUP BY m.user_id, u.username ORDER BY unread DESC, last_at DESC LIMIT 200'
  );
  res.json({ threads: rows });
}));

app.get('/api/support/threads/:userId', authRequired, staffRequired, wrap(async (req, res) => {
  const userId = Number(req.params.userId);
  if (!Number.isInteger(userId) || userId <= 0) fail(400, 'Некорректный пользователь');
  const u = await get('SELECT id, username, avatar, balance, role, is_blocked, created_at FROM users WHERE id = ?', [userId]);
  if (!u) fail(404, 'Пользователь не найден');
  const messages = await all(
    'SELECT id, text, from_support, created_at, staff_id, read_by_staff, is_hidden, hidden_at FROM support_messages WHERE user_id = ? ORDER BY id ASC LIMIT 1000',
    [userId]
  );
  await run('UPDATE support_messages SET read_by_staff = 1 WHERE user_id = ? AND from_support = 0 AND read_by_staff = 0', [userId]);
    /* dealsForThreadOK */
  const deals = await all(
    'SELECT d.id, d.price, d.status, d.buyer_id, d.seller_id, p.title AS product_title, ub.username AS buyer, us.username AS seller FROM deals d JOIN products p ON p.id = d.product_id JOIN users ub ON ub.id = d.buyer_id JOIN users us ON us.id = d.seller_id WHERE d.buyer_id = ? OR d.seller_id = ? ORDER BY d.id DESC LIMIT 10',
    [userId, userId]
  );
  res.json({ user: u, messages, deals });
}));

app.post('/api/support/threads/:userId', authRequired, staffRequired, wrap(async (req, res) => {
  const userId = Number(req.params.userId);
  if (!Number.isInteger(userId) || userId <= 0) fail(400, 'Некорректный пользователь');
  const text = (req.body?.text || '').toString().trim();
  if (!text || text.length > 2000) fail(400, 'Сообщение 1-2000 символов');
  const u = await get('SELECT id FROM users WHERE id = ?', [userId]);
  if (!u) fail(404, 'Пользователь не найден');
  const r = await run(
    'INSERT INTO support_messages (user_id, text, from_support, staff_id, read_by_staff) VALUES (?, ?, 1, ?, 1)',
    [userId, text, req.user.id]
  );
  await run(
    'INSERT INTO admin_log (actor_id, action, target_user_id, detail) VALUES (?, ?, ?, ?)',
    [req.user.id, 'support_reply', userId, text.slice(0, 200)]
  );
  const row = await get('SELECT id, text, from_support, created_at, staff_id FROM support_messages WHERE id = ?', [r.lastID]);
  res.json({ message: row });
}));


/* Скрытие сообщения поддержки — staff */
app.post('/api/support/messages/:id/hide', authRequired, staffRequired, wrap(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) fail(400, 'Некорректное сообщение');
  const m = await get('SELECT id, user_id, text, is_hidden FROM support_messages WHERE id = ?', [id]);
  if (!m) fail(404, 'Сообщение не найдено');
  if (Number(m.is_hidden) === 1) fail(400, 'Уже скрыто');
  await run(
    "UPDATE support_messages SET is_hidden = 1, hidden_by = ?, hidden_at = datetime('now') WHERE id = ? AND (is_hidden IS NULL OR is_hidden = 0)",
    [req.user.id, id]
  );
  await run(
    'INSERT INTO admin_log (actor_id, action, target_user_id, detail) VALUES (?, ?, ?, ?)',
    [req.user.id, 'support_hide_message', m.user_id, ('#' + id + ': ' + m.text).slice(0, 200)]
  );
  const row = await get('SELECT id, is_hidden, hidden_at FROM support_messages WHERE id = ?', [id]);
  res.json({ success: true, message: row });
}));
/* Проверка блокировки пользователя */
async function isBlocked(userId) {
  const row = await get('SELECT is_blocked FROM users WHERE id = ?', [userId]);
  return Number((row && row.is_blocked) || 0) === 1;
}

/* ============ HEALTH ============ */
app.get('/api/health', wrap(async (_req, res) => {
  const r = await get('SELECT 1 AS ok');
  res.json({
    ok: !!(r && Number(r.ok) === 1),
    env: NODE_ENV,
    db: 'turso',
    storage: USE_BLOB ? 'blob' : 'disk',
  });
}));

/* ============ ADMIN ============ */

/* Споры: список */
app.get('/api/admin/disputes', authRequired, staffRequired, wrap(async (req, res) => {
  const rows = await all(
    `SELECT d.id, d.price, d.created_at, d.status,
            p.title AS product_title, p.image AS product_image,
            ub.id AS buyer_id, ub.username AS buyer,
            us.id AS seller_id, us.username AS seller
     FROM deals d
     JOIN products p ON p.id = d.product_id
     JOIN users ub ON ub.id = d.buyer_id
     JOIN users us ON us.id = d.seller_id
     WHERE d.status = 'disputed'
     ORDER BY d.id DESC LIMIT 200`
  );
  res.json({ disputes: rows });
}));

/* Спор: разрешение. action = 'payout' (продавцу) | 'refund' (покупателю) */
app.post('/api/admin/disputes/:id/resolve', authRequired, staffRequired, wrap(async (req, res) => {
  const dealId = Number(req.params.id);
  if (!Number.isInteger(dealId) || dealId <= 0) fail(400, 'Некорректная сделка');
  const action = (req.body?.action || '').toString();
  const note = (req.body?.note || '').toString().trim().slice(0, 500);
  if (action !== 'payout' && action !== 'refund') fail(400, 'action: payout или refund');

  const result = await tx(async () => {
    const d = await get('SELECT * FROM deals WHERE id = ?', [dealId]);
    if (!d) fail(404, 'Сделка не найдена');

    const newStatus = action === 'payout' ? 'completed' : 'refunded';
    const claim = await run(
      `UPDATE deals SET status = ? WHERE id = ? AND status = 'disputed'`,
      [newStatus, d.id]
    );
    if (claim.changes !== 1) fail(409, 'Сделка уже не в споре');

    if (action === 'payout') {
      await run('UPDATE users SET balance = balance + ? WHERE id = ?', [d.price, d.seller_id]);
      await run(
        `INSERT INTO transactions (user_id, amount, type, note) VALUES (?, ?, 'escrow_release', ?)`,
        [d.seller_id, d.price, `Спор по сделке #${d.id} решён в пользу продавца`]
      );
    } else {
      await run('UPDATE users SET balance = balance + ? WHERE id = ?', [d.price, d.buyer_id]);
      await run(
        `INSERT INTO transactions (user_id, amount, type, note) VALUES (?, ?, 'escrow_refund', ?)`,
        [d.buyer_id, d.price, `Возврат по спору #${d.id}`]
      );
    }

    const messageText = action === 'payout'
      ? `Спор по сделке #${d.id} закрыт: средства (${d.price} ₽) переведены продавцу. ${note}`.trim()
      : `Спор по сделке #${d.id} закрыт: средства (${d.price} ₽) возвращены покупателю. ${note}`.trim();

    await run(
      `INSERT INTO support_messages (user_id, text, from_support, staff_id, read_by_staff)
       VALUES (?, ?, 1, ?, 1)`,
      [d.buyer_id, messageText, req.user.id]
    );
    await run(
      `INSERT INTO support_messages (user_id, text, from_support, staff_id, read_by_staff)
       VALUES (?, ?, 1, ?, 1)`,
      [d.seller_id, messageText, req.user.id]
    );

    await run(
      `INSERT INTO admin_log (actor_id, action, target_user_id, detail) VALUES (?, ?, ?, ?)`,
      [req.user.id, 'dispute_' + action, d.buyer_id, `deal #${d.id}, ${d.price} ₽. ${note}`.slice(0, 500)]
    );

    return { dealId: d.id, status: newStatus, amount: d.price };
  });

  res.json({ success: true, ...result });
}));

/* Юзеры: список + поиск */
app.get('/api/admin/users', authRequired, staffRequired, wrap(async (req, res) => {
  const q = (req.query.q || '').toString().trim();
  const limit = Math.min(Number(req.query.limit) || 100, 300);
  let rows;
  if (q) {
    rows = await all(
      `SELECT id, username, balance, role, avatar, created_at
       FROM users WHERE username LIKE ? ORDER BY id ASC LIMIT ?`,
      ['%' + q + '%', limit]
    );
  } else {
    rows = await all(
      `SELECT id, username, balance, role, avatar, created_at
       FROM users ORDER BY id ASC LIMIT ?`,
      [limit]
    );
  }
  res.json({ users: rows });
}));

/* Смена роли — только owner */
/* Блокировка пользователя — staff (admin не может блокировать admin/owner) */
app.post('/api/admin/users/:id/block', authRequired, staffRequired, wrap(async (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isInteger(userId) || userId <= 0) fail(400, 'Некорректный пользователь');
  const blocked = req.body?.blocked === true || req.body?.blocked === 1;
  const reason = (req.body?.reason || '').toString().trim().slice(0, 200);
  const target = await get('SELECT id, username, role, is_blocked FROM users WHERE id = ?', [userId]);
  if (!target) fail(404, 'Пользователь не найден');
  if (userId === req.user.id) fail(400, 'Нельзя заблокировать самого себя');
  if (target.role === 'owner') fail(403, 'Нельзя заблокировать owner');
  if (target.role === 'admin' && req.user.role !== 'owner')
    fail(403, 'Только owner может блокировать администратора');
  if (Number(target.is_blocked || 0) === (blocked ? 1 : 0))
    fail(400, blocked ? 'Пользователь уже заблокирован' : 'Пользователь не заблокирован');
  await run('UPDATE users SET is_blocked = ? WHERE id = ?', [blocked ? 1 : 0, userId]);
  await run(
    'INSERT INTO admin_log (actor_id, action, target_user_id, detail) VALUES (?, ?, ?, ?)',
    [req.user.id, blocked ? 'support_block_user' : 'support_unblock_user', userId, reason || 'без причины']
  );
  res.json({ success: true, user: { id: userId, username: target.username, is_blocked: blocked ? 1 : 0 } });
}));

app.post('/api/admin/users/:id/role', authRequired, ownerRequired, wrap(async (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isInteger(userId) || userId <= 0) fail(400, 'Некорректный пользователь');
  const role = (req.body?.role || '').toString();
  if (!['user', 'admin', 'owner'].includes(role)) fail(400, 'role: user | admin | owner');
  if (userId === req.user.id && role !== 'owner')
    fail(400, 'Нельзя снять owner с самого себя');
  const u = await get('SELECT id, username, role FROM users WHERE id = ?', [userId]);
  if (!u) fail(404, 'Пользователь не найден');
  await run('UPDATE users SET role = ? WHERE id = ?', [role, userId]);
  await run(
    `INSERT INTO admin_log (actor_id, action, target_user_id, detail) VALUES (?, ?, ?, ?)`,
    [req.user.id, 'set_role', userId, `${u.role || 'user'} → ${role}`]
  );
  res.json({ success: true, user: { id: u.id, username: u.username, role } });
}));

/* Изменение баланса — только owner */
app.post('/api/admin/users/:id/balance', authRequired, ownerRequired, wrap(async (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isInteger(userId) || userId <= 0) fail(400, 'Некорректный пользователь');
  const amount = Math.round(Number(req.body?.amount));
  if (!Number.isFinite(amount) || amount === 0 || Math.abs(amount) > 1_000_000)
    fail(400, 'Сумма от -1 000 000 до 1 000 000, не 0');
  const note = (req.body?.note || '').toString().trim().slice(0, 200) || 'Корректировка администратором';

  const out = await tx(async () => {
    const u = await get('SELECT id, username, balance FROM users WHERE id = ?', [userId]);
    if (!u) fail(404, 'Пользователь не найден');
    if (amount < 0 && u.balance + amount < 0) fail(400, 'Недостаточно средств у пользователя');
    await run('UPDATE users SET balance = balance + ? WHERE id = ?', [amount, userId]);
    await run(
      `INSERT INTO transactions (user_id, amount, type, note) VALUES (?, ?, 'admin_adjust', ?)`,
      [userId, amount, note]
    );
    await run(
      `INSERT INTO admin_log (actor_id, action, target_user_id, detail) VALUES (?, ?, ?, ?)`,
      [req.user.id, 'balance_adjust', userId, `${amount > 0 ? '+' : ''}${amount} ₽. ${note}`.slice(0, 500)]
    );
    const fresh = await get('SELECT balance FROM users WHERE id = ?', [userId]);
    return { userId, balance: fresh.balance };
  });
  res.json({ success: true, ...out });
}));

/* ============ ERROR HANDLER (последний) ============ */
app.use((err, _req, res, _next) => {
  if (err instanceof HttpError) return res.status(err.code).json({ error: err.message });
  if (err && err.code === 'LIMIT_FILE_SIZE') return res.status(400).json({ error: 'Файл больше 3 МБ' });
  if (err && /Только изображения/.test(err.message || '')) return res.status(400).json({ error: err.message });
  console.error('[error]', err);
  res.status(500).json({ error: 'Внутренняя ошибка сервера' });
});

/* ============ ФИНАЛ ============ */
if (require.main === module) {
  ensureDb()
    .then(() => app.listen(PORT, () => console.log(`✅ http://localhost:${PORT}`)))
    .catch((e) => { console.error('DB init failed:', e); process.exit(1); });
}

module.exports = app;
