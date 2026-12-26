// Persistence for the Crown and Grove hub.
//
// On Render, DATABASE_URL points to Supabase PostgreSQL (session pooler) and
// every record lives in a single hub_kv table (key text primary key,
// value jsonb). For local runs and automated tests, the same interface uses an
// atomic JSON file. Always use the Supabase pooler hostname (IPv4); the direct
// db.<ref>.supabase.co hostname is IPv6-only.

const fs = require('fs');
const path = require('path');

function createStore(options = {}) {
  const databaseUrl = options.databaseUrl || process.env.DATABASE_URL || '';
  const filePath = options.filePath || path.join(__dirname, 'data', 'hub.json');

  if (databaseUrl) {
    const { Pool } = require('pg');
    const pool = new Pool({ connectionString: databaseUrl, ssl: { rejectUnauthorized: false } });
    let ready = null;
    async function init() {
      if (!ready) {
        ready = pool.query('CREATE TABLE IF NOT EXISTS hub_kv (key TEXT PRIMARY KEY, value JSONB NOT NULL)')
          .then(() => true);
      }
      return ready;
    }
    return {
      backend: 'postgres',
      async init() { await init(); },
      async get(key, fallback = null) {
        await init();
        const res = await pool.query('SELECT value FROM hub_kv WHERE key = $1', [key]);
        return res.rows.length ? res.rows[0].value : fallback;
      },
      async set(key, value) {
        await init();
        await pool.query(
          'INSERT INTO hub_kv (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value',
          [key, JSON.stringify(value)]
        );
      },
      async list(prefix) {
        await init();
        const res = await pool.query('SELECT key, value FROM hub_kv WHERE key LIKE $1 ORDER BY key', [prefix + '%']);
        return res.rows.map(r => ({ key: r.key, value: r.value }));
      },
      async delete(key) {
        await init();
        await pool.query('DELETE FROM hub_kv WHERE key = $1', [key]);
      },
      async close() { await pool.end(); }
    };
  }

  let cache = null;
  function load() {
    if (cache) return cache;
    try {
      cache = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch (e) {
      cache = {};
    }
    return cache;
  }
  function flush() {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmp = filePath + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(load(), null, 2));
    fs.renameSync(tmp, filePath);
  }
  return {
    backend: 'file',
    async init() { load(); },
    async get(key, fallback = null) {
      const data = load();
      return Object.prototype.hasOwnProperty.call(data, key) ? data[key] : fallback;
    },
    async set(key, value) {
      load()[key] = value;
      flush();
    },
    async list(prefix) {
      return Object.entries(load())
        .filter(([k]) => k.startsWith(prefix))
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([key, value]) => ({ key, value }));
    },
    async delete(key) {
      delete load()[key];
      flush();
    },
    async close() {}
  };
}

module.exports = { createStore };
