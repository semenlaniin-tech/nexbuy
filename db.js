require('dotenv').config();
const { createClient } = require('@libsql/client');
const { AsyncLocalStorage } = require('async_hooks');

if (!process.env.TURSO_DATABASE_URL || !process.env.TURSO_AUTH_TOKEN) {
  console.error('❌ TURSO_DATABASE_URL / TURSO_AUTH_TOKEN не заданы в .env');
  process.exit(1);
}

const client = createClient({
  url: process.env.TURSO_DATABASE_URL,
  authToken: process.env.TURSO_AUTH_TOKEN,
});

const als = new AsyncLocalStorage();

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
      if (!isNetworkError(e) || i === attempts - 1) throw e;
      const wait = 200 * Math.pow(2, i); // 200, 400, 800 мс
      console.warn(`[db] retry ${i + 1}/${attempts - 1} in ${wait}ms (${e.cause?.code || e.code || e.message})`);
      await new Promise((r) => setTimeout(r, wait));
    }
  }
  throw lastErr;
}

/* ===== запросы с retry (кроме writes внутри tx) ===== */
const run = async (sql, p = []) => {
  const inTx = Boolean(als.getStore());
  const exec = als.getStore() || client;
  const attempt = async () => {
    const r = await exec.execute({ sql, args: p });
    return { lastID: Number(r.lastInsertRowid ?? 0), changes: Number(r.rowsAffected ?? 0) };
  };
  /* внутри tx — без retry: запрос мог частично примениться */
  return inTx ? attempt() : withRetry(attempt);
};

const get = async (sql, p = []) => {
  const exec = als.getStore() || client;
  return withRetry(async () => {
    const r = await exec.execute({ sql, args: p });
    return r.rows[0];
  });
};

const all = async (sql, p = []) => {
  const exec = als.getStore() || client;
  return withRetry(async () => {
    const r = await exec.execute({ sql, args: p });
    return r.rows;
  });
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