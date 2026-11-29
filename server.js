require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';

app.use(cors({
  origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(',') : true,
  credentials: false,
}));
app.use(express.json({ limit: '1mb' }));

/* ==========================================================
   Статика: uploads + сам фронтенд из /public
   ========================================================== */
const UPLOAD_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
app.use('/uploads', express.static(UPLOAD_DIR, { maxAge: '1d' }));
app.use(express.static(path.join(__dirname, 'public')));

/* ==========================================================
   Multer
   ========================================================== */
const ALLOWED_MIME = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
    filename: (_req, file, cb) => {
      const ext = (path.extname(file.originalname) || '.jpg').toLowerCase();
      cb(null, `${Date.now()}-${Math.random().toString(36).slice(2, 8)}${ext}`);
    },
  }),
  limits: { fileSize: 3 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (!ALLOWED_MIME.includes(file.mimetype)) return cb(new Error('Только изображения'));
    cb(null, true);
  },
});

/* ==========================================================
   БД
   ========================================================== */
const db = new sqlite3.Database(path.join(__dirname, 'database.db'));
db.run('PRAGMA foreign_keys = ON');

const run = (sql, p = []) => new Promise((res, rej) =>
  db.run(sql, p, function (e) { e ? rej(e) : res(this); }));
const get = (sql, p = []) => new Promise((res, rej) =>
  db.get(sql, p, (e, r) => e ? rej(e) : res(r)));
const all = (sql, p = []) => new Promise((res, rej) =>
  db.all(sql, p, (e, r) => e ? rej(e) : res(r)));

let txQueue = Promise.resolve();
function transaction(fn) {
  const exec = async () => {
    await run('BEGIN IMMEDIATE');
    try { const r = await fn(); await run('COMMIT'); return r; }
    catch (e) { await run('ROLLBACK').catch(() => {}); throw e; }
  };
  const next = txQueue.then(exec, exec);
  txQueue = next.catch(() => {});
  return next;
}

/* ==========================================================
   Ошибки
   ========================================================== */
class HttpError extends Error {
  constructor(code, msg) { super(msg); this.code = code; }
}
const fail = (code, msg) => { throw new HttpError(code, msg); };

/* ==========================================================
   Auth middleware
   ========================================================== */
function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Требуется авторизация' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Сессия истекла, войдите снова' }); }
}

const publicUser = (u) => ({
  id: u.id,
  username: u.username,
  balance: u.balance,
  avatar: u.avatar || null,
});

/* ==========================================================
   Rate limit
   ========================================================== */
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 20,
  standardHeaders: true, legacyHeaders: false,
});
const regLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, max: 10,
  standardHeaders: true, legacyHeaders: false,
});

/* ==========================================================
   Схема
   ========================================================== */
async function initDb() {
  await run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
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

  await run('CREATE INDEX IF NOT EXISTS idx_products_status ON products(status)');
  await run('CREATE INDEX IF NOT EXISTS idx_deals_buyer ON deals(buyer_id)');
  await run('CREATE INDEX IF NOT EXISTS idx_deals_seller ON deals(seller_id)');
}

/* ==========================================================
   AUTH
   ========================================================== */
app.post('/api/register', regLimiter, async (req, res, next) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    if (!/^[a-zA-Z0-9_.-]{3,20}$/.test(username))
      fail(400, 'Логин: 3–20 символов (буквы, цифры, _ . -)');
    if (password.length < 6) fail(400, 'Пароль — минимум 6 символов');

    const hash = await bcrypt.hash(password, 10);
    const r = await run(
      'INSERT INTO users (username, password_hash, balance) VALUES (?, ?, 0)',
      [username, hash]
    );
    const user = await get('SELECT * FROM users WHERE id = ?', [r.lastID]);
    const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ success: true, token, user: publicUser(user) });
  } catch (e) {
    if (String(e.message).includes('UNIQUE'))
      return res.status(400).json({ error: 'Такой пользователь уже есть' });
    next(e);
  }
});

app.post('/api/login', loginLimiter, async (req, res, next) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const user = await get('SELECT * FROM users WHERE username = ?', [username]);
    const ok = await bcrypt.compare(
      password,
      user?.password_hash ||
        '$2a$10$invalidinvalidinvalidinvalidinvalidinvalidinvalidin'
    );
    if (!user || !ok) return res.status(401).json({ error: 'Неверный логин или пароль' });
    const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ success: true, token, user: publicUser(user) });
  } catch (e) { next(e); }
});

app.get('/api/me', auth, async (req, res, next) => {
  try {
    const u = await get('SELECT * FROM users WHERE id = ?', [req.user.id]);
    if (!u) return res.status(404).json({ error: 'Пользователь не найден' });
    res.json({ user: publicUser(u) });
  } catch (e) { next(e); }
});

app.post('/api/me/avatar', auth, upload.single('avatar'), async (req, res, next) => {
  try {
    if (!req.file) fail(400, 'Файл не загружен');
    const pathToSave = `/uploads/${req.file.filename}`;
    await run('UPDATE users SET avatar = ? WHERE id = ?', [pathToSave, req.user.id]);
    res.json({ success: true, avatar: pathToSave });
  } catch (e) { next(e); }
});

/* ==========================================================
   ТОВАРЫ
   ========================================================== */
app.get('/api/products', async (req, res, next) => {
  try {
    const q = String(req.query.q || '').trim();
    const cat = String(req.query.category || '').trim();
    let sql = `SELECT p.id, p.title, p.price, p.description, p.category, p.image,
                      p.seller_id, p.created_at,
                      u.username AS seller
               FROM products p
               JOIN users u ON u.id = p.seller_id
               WHERE p.status = 'active'`;
    const params = [];
    if (q) {
      sql += ' AND (p.title LIKE ? OR p.description LIKE ?)';
      params.push(`%${q}%`, `%${q}%`);
    }
    if (cat && cat !== 'all') {
      sql += ' AND p.category = ?';
      params.push(cat);
    }
    sql += ' ORDER BY p.id DESC LIMIT 100';
    res.json(await all(sql, params));
  } catch (e) { next(e); }
});

app.post('/api/products', auth, upload.single('image'), async (req, res, next) => {
  try {
    const title = String(req.body.title || '').trim();
    const description = String(req.body.description || '').trim();
    const category = String(req.body.category || 'other').trim();
    const price = Number(req.body.price);

    if (title.length < 3 || title.length > 80) fail(400, 'Название: 3–80 символов');
    if (description.length < 5 || description.length > 1000) fail(400, 'Описание: 5–1000 символов');
    if (!Number.isInteger(price) || price < 10 || price > 500000) fail(400, 'Цена: 10–500 000 ₽');
    if (!['robux', 'accounts', 'skins', 'gift'].includes(category)) fail(400, 'Неверная категория');

    const image = req.file ? `/uploads/${req.file.filename}` : null;
    const r = await run(
      `INSERT INTO products (title, price, description, category, image, seller_id)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [title, price, description, category, image, req.user.id]
    );
    res.json({ success: true, productId: r.lastID });
  } catch (e) { next(e); }
});

app.get('/api/my/products', auth, async (req, res, next) => {
  try {
    res.json(await all(
      `SELECT id, title, price, description, category, image, status, created_at
       FROM products WHERE seller_id = ? ORDER BY id DESC`,
      [req.user.id]
    ));
  } catch (e) { next(e); }
});

/* ==========================================================
   ПОКУПКА (эскроу)
   ========================================================== */
app.post('/api/products/:id/buy', auth, async (req, res, next) => {
  try {
    const productId = Number(req.params.id);
    const result = await transaction(async () => {
      const p = await get(
        `SELECT * FROM products WHERE id = ? AND status = 'active'`,
        [productId]
      );
      if (!p) fail(404, 'Товар не найден или уже продан');
      if (p.seller_id === req.user.id) fail(400, 'Нельзя купить собственный товар');

      const buyer = await get('SELECT balance FROM users WHERE id = ?', [req.user.id]);
      if (!buyer || buyer.balance < p.price) fail(400, 'Недостаточно средств');

      await run('UPDATE users SET balance = balance - ? WHERE id = ?', [p.price, req.user.id]);
      await run(`UPDATE products SET status = 'sold' WHERE id = ?`, [p.id]);

      const deal = await run(
        `INSERT INTO deals (product_id, buyer_id, seller_id, price, status)
         VALUES (?, ?, ?, ?, 'held')`,
        [p.id, req.user.id, p.seller_id, p.price]
      );

      await run(
        `INSERT INTO transactions (user_id, amount, type, note)
         VALUES (?, ?, 'purchase', ?)`,
        [req.user.id, -p.price, `Покупка «${p.title}»`]
      );

      const sellerRow = await get('SELECT username FROM users WHERE id = ?', [p.seller_id]);
      const buyerRow = await get('SELECT username FROM users WHERE id = ?', [req.user.id]);

      return {
        dealId: deal.lastID,
        price: p.price,
        title: p.title,
        seller: sellerRow?.username,
        buyer: buyerRow?.username,
        seller_id: p.seller_id,
        buyer_id: req.user.id,
      };
    });
    res.json({ success: true, ...result });
  } catch (e) { next(e); }
});

/* ==========================================================
   СДЕЛКИ
   ========================================================== */
async function loadDealForUser(dealId, userId) {
  const d = await get('SELECT * FROM deals WHERE id = ?', [dealId]);
  if (!d) fail(404, 'Сделка не найдена');
  if (d.buyer_id !== userId && d.seller_id !== userId) fail(403, 'Нет доступа к сделке');
  return d;
}

app.get('/api/deals', auth, async (req, res, next) => {
  try {
    const rows = await all(
      `SELECT d.id, d.product_id, d.buyer_id, d.seller_id, d.price, d.status, d.created_at,
              p.title,
              b.username AS buyer,
              s.username AS seller
       FROM deals d
       JOIN products p ON p.id = d.product_id
       JOIN users b ON b.id = d.buyer_id
       JOIN users s ON s.id = d.seller_id
       WHERE d.buyer_id = ? OR d.seller_id = ?
       ORDER BY d.id DESC LIMIT 100`,
      [req.user.id, req.user.id]
    );
    res.json(rows);
  } catch (e) { next(e); }
});

app.get('/api/deals/:id', auth, async (req, res, next) => {
  try {
    const d = await loadDealForUser(Number(req.params.id), req.user.id);
    const p = await get('SELECT title FROM products WHERE id = ?', [d.product_id]);
    const b = await get('SELECT username FROM users WHERE id = ?', [d.buyer_id]);
    const s = await get('SELECT username FROM users WHERE id = ?', [d.seller_id]);
    res.json({ ...d, title: p?.title, buyer: b?.username, seller: s?.username });
  } catch (e) { next(e); }
});

app.post('/api/deals/:id/confirm', auth, async (req, res, next) => {
  try {
    await transaction(async () => {
      const d = await loadDealForUser(Number(req.params.id), req.user.id);
      if (d.buyer_id !== req.user.id) fail(403, 'Подтвердить может только покупатель');
      if (d.status !== 'held') fail(400, 'Сделка уже закрыта');

      await run(`UPDATE deals SET status = 'completed' WHERE id = ?`, [d.id]);
      await run('UPDATE users SET balance = balance + ? WHERE id = ?', [d.price, d.seller_id]);
      await run(
        `INSERT INTO transactions (user_id, amount, type, note)
         VALUES (?, ?, 'sale', ?)`,
        [d.seller_id, d.price, `Продажа по сделке #${d.id}`]
      );
    });
    res.json({ success: true });
  } catch (e) { next(e); }
});

app.post('/api/deals/:id/report', auth, async (req, res, next) => {
  try {
    await transaction(async () => {
      const d = await loadDealForUser(Number(req.params.id), req.user.id);
      if (d.status !== 'held') fail(400, 'Сделка уже закрыта');
      await run(`UPDATE deals SET status = 'disputed' WHERE id = ?`, [d.id]);
      await run(
        `INSERT INTO support_messages (user_id, text, from_support) VALUES (?, ?, 0)`,
        [req.user.id, `Жалоба по сделке #${d.id} на сумму ${d.price} ₽`]
      );
    });
    res.json({ success: true });
  } catch (e) { next(e); }
});

/* ==========================================================
   СООБЩЕНИЯ СДЕЛКИ
   ========================================================== */
app.get('/api/deals/:id/messages', auth, async (req, res, next) => {
  try {
    const d = await loadDealForUser(Number(req.params.id), req.user.id);
    res.json(await all(
      `SELECT m.id, m.text, m.sender_id, m.created_at, u.username AS sender
       FROM messages m
       JOIN users u ON u.id = m.sender_id
       WHERE m.deal_id = ?
       ORDER BY m.id ASC`,
      [d.id]
    ));
  } catch (e) { next(e); }
});

app.post('/api/deals/:id/messages', auth, async (req, res, next) => {
  try {
    const d = await loadDealForUser(Number(req.params.id), req.user.id);
    if (d.status !== 'held' && d.status !== 'disputed')
      fail(400, 'Сделка закрыта, чат недоступен');
    const text = String(req.body.text || '').trim().slice(0, 2000);
    if (!text) fail(400, 'Пустое сообщение');
    const r = await run(
      'INSERT INTO messages (deal_id, sender_id, text) VALUES (?, ?, ?)',
      [d.id, req.user.id, text]
    );
    res.json({ success: true, messageId: r.lastID });
  } catch (e) { next(e); }
});

/* ==========================================================
   БАЛАНС И ИСТОРИЯ
   ========================================================== */
app.post('/api/deposit', auth, async (req, res, next) => {
  try {
    if (process.env.NODE_ENV === 'production')
      return res.status(403).json({ error: 'Пополнение отключено в production' });
    const amount = Number(req.body.amount);
    if (!Number.isInteger(amount) || amount <= 0 || amount > 100000)
      fail(400, 'Некорректная сумма');

    await transaction(async () => {
      await run('UPDATE users SET balance = balance + ? WHERE id = ?', [amount, req.user.id]);
      await run(
        `INSERT INTO transactions (user_id, amount, type, note)
         VALUES (?, ?, 'deposit', 'Пополнение (dev)')`,
        [req.user.id, amount]
      );
    });
    const u = await get('SELECT balance FROM users WHERE id = ?', [req.user.id]);
    res.json({ success: true, balance: u.balance });
  } catch (e) { next(e); }
});

app.get('/api/history', auth, async (req, res, next) => {
  try {
    res.json(await all(
      `SELECT amount, type, note, created_at
       FROM transactions WHERE user_id = ?
       ORDER BY id DESC LIMIT 100`,
      [req.user.id]
    ));
  } catch (e) { next(e); }
});

/* ==========================================================
   ПОДДЕРЖКА
   ========================================================== */
app.get('/api/support/messages', auth, async (req, res, next) => {
  try {
    res.json(await all(
      `SELECT text, from_support, created_at
       FROM support_messages WHERE user_id = ?
       ORDER BY id ASC LIMIT 200`,
      [req.user.id]
    ));
  } catch (e) { next(e); }
});

app.post('/api/support/messages', auth, async (req, res, next) => {
  try {
    const text = String(req.body.text || '').trim().slice(0, 2000);
    if (!text) fail(400, 'Пустое сообщение');
    await run(
      `INSERT INTO support_messages (user_id, text, from_support) VALUES (?, ?, 0)`,
      [req.user.id, text]
    );
    res.json({ success: true });
  } catch (e) { next(e); }
});

/* ==========================================================
   404 для API + обработчик ошибок
   ========================================================== */
app.use('/api', (_req, res) => res.status(404).json({ error: 'Не найдено' }));

app.use((err, _req, res, _next) => {
  if (err instanceof HttpError) return res.status(err.code).json({ error: err.message });
  if (err.code === 'LIMIT_FILE_SIZE') return res.status(400).json({ error: 'Файл больше 3 МБ' });
  if (String(err.message).includes('Только изображения'))
    return res.status(400).json({ error: 'Только jpeg/png/webp/gif' });
  console.error('[error]', err);
  res.status(500).json({ error: 'Внутренняя ошибка сервера' });
});

/* ==========================================================
   Запуск
   ========================================================== */
initDb()
  .then(() => {
    app.listen(PORT, () => console.log(`✅ http://localhost:${PORT}`));
  })
  .catch((e) => {
    console.error('DB init failed:', e);
    process.exit(1);
  });