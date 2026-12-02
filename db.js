require('dotenv').config();
const { createClient } = require('@libsql/client');
const { AsyncLocalStorage } = require('async_hooks');

if (!process.env.TURSO_DATABASE_URL || !process.env.TURSO_AUTH_TOKEN) {
  console.error('❌ TURSO_DATABASE_URL / TURSO_AUTH_TOKEN не заданы в .env');
  process.exit(1);
}

function makeClient() {
  return createClient({
    url: process.env.TURSO_DATABASE_URL,
    authToken: process.env.TURSO_AUTH_TOKEN,
  });
}

let client = makeClient();
const als = new AsyncLocalStorage();

/* Пересоздать клиент — спасение от «отравленных» keep-alive соединений */
async function resetClient() {
  try { await client.close?.(); } catch {}
  client = makeClient();
  console.warn('[db] client recreated');
}

const QUERY_TIMEOUT_MS = 25000;

/* Обёртка над execute с таймаутом. Возврат при таймауте → код ETIMEDOUT,
   срабатывает withRetry, клиент пересоздаётся, следующий attempt идёт на новом. */
async function execWithTimeout(exec, sql, args) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error('db query timeout'), { code: 'ETIMEDOUT' }));
    }, QUERY_TIMEOUT_MS);
  });
  try {
    return await Promise.race([exec.execute({ sql, args }), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/* ===== retry для сетевых флапов ===== */
const RETRY_CODES = new Set([
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_SOCKET',
  'UND_ERR_CLOSED',
  'ECONNRESET',
  'ECONNREFUSED',
  'ETIMEDOUT',
  'EAI_AGAIN',
]);

function isNetworkError(e) {
  if (!e) return false;
  const code = e.cause?.code || e.code || '';
  if (RETRY_CODES.has(code)) return true;
  const msg = String(e.message || '');
  return msg.includes('fetch failed') || msg.includes('Headers Timeout');
}

async function withRetry(fn, attempts = 3) {
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fn();
    } catch (e) {
      lastErr = e;
      const code = e.cause?.code || e.code || '';
      /* На таймауте сразу пересоздаём клиент — старый сокет уже не оживёт */
      if (code === 'ETIMEDOUT' || code === 'UND_ERR_HEADERS_TIMEOUT' || /timeout/i.test(e.message || '')) {
        await resetClient();
      }
      if (!isNetworkError(e) || i === attempts - 1) throw e;
      const wait = 200 * Math.pow(2, i);
      console.warn(`[db] retry ${i + 1}/${attempts - 1} in ${wait}ms (${code || e.message})`);
      await new Promise((r) => setTimeout(r, wait));
    }
  }
  throw lastErr;
}

/* ===== запросы ===== */
const run = async (sql, p = []) => {
  const inTx = Boolean(als.getStore());
  const currentExecutor = () => als.getStore() || client;
  const attempt = async () => {
    const r = await execWithTimeout(currentExecutor(), sql, p);
    return { lastID: Number(r.lastInsertRowid ?? 0), changes: Number(r.rowsAffected ?? 0) };
  };
  return inTx ? attempt() : withRetry(attempt);
};

const get = async (sql, p = []) => {
  const inTx = Boolean(als.getStore());
  const currentExecutor = () => als.getStore() || client;
  const attempt = async () => {
    const r = await execWithTimeout(currentExecutor(), sql, p);
    return r.rows[0];
  };
  return inTx ? attempt() : withRetry(attempt);
};

const all = async (sql, p = []) => {
  const inTx = Boolean(als.getStore());
  const currentExecutor = () => als.getStore() || client;
  const attempt = async () => {
    const r = await execWithTimeout(currentExecutor(), sql, p);
    return r.rows;
  };
  return inTx ? attempt() : withRetry(attempt);
};

/* ===== транзакция ===== */
const tx = async (fn) => {
  const t = await client.transaction('write');
  try {
    const result = await als.run(t, () => fn());
    await t.commit();
    return result;
  } catch (e) {
    try { await t.rollback(); } catch {}
    throw e;
  }
};

module.exports = { client, run, get, all, tx };