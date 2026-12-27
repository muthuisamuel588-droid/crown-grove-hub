// Crown and Grove Hub (Render Web Service + Managed PostgreSQL).
//
// This is the company-controlled side of the Lorraine Traders POS ecosystem:
//  - Company ID (or email) + password for every activation, renewal, suspension,
//    revocation, APK pairing, update release and maintenance action.
//  - Signed, Install-ID-bound activation commands delivered by outbound polling.
//  - Append-only roll-up ledger (sales, expenses, salaries, profit) under each
//    branch name. No products, prices, stock or staff details are stored here.
//  - Signed update manifests with staged rollout.

const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { WebSocketServer } = require('ws');
const { signEntitlement, verifyEntitlement, ACTIONS } = require('../activation');
const { createStore } = require('./store');
const { createCompanyAuth } = require('./company-auth');
const { isEmailResetConfigured, sendResetCodeEmail } = require('../reset-email');

const PORT = process.env.PORT || 4100;
const COMPANY_KEY_FILE = process.env.COMPANY_PRIVATE_KEY_FILE || path.join(__dirname, '..', 'company-private.key.json');

function loadCompanyPrivateKey() {
  if (process.env.COMPANY_PRIVATE_KEY) return process.env.COMPANY_PRIVATE_KEY.trim();
  const raw = fs.readFileSync(COMPANY_KEY_FILE, 'utf8');
  const parsed = JSON.parse(raw);
  return parsed.private_key_base64 || raw.trim();
}

async function createHub(options = {}) {
  const store = options.store || createStore(options);
  const companyAuth = options.companyAuth || createCompanyAuth(store);
  const privateKey = options.privateKey || loadCompanyPrivateKey();
  const sendResetEmail = options.sendResetEmail || sendResetCodeEmail;
  await store.init();

  const app = express();
  app.use(express.json({ limit: '2mb' }));

  async function nextSeq(name) {
    const n = Number(await store.get('seq:' + name, 0)) + 1;
    await store.set('seq:' + name, n);
    return n;
  }
  async function audit(actor, action, target, detail) {
    const id = await nextSeq('audit');
    await store.set(`audit:${String(id).padStart(10, '0')}`, {
      id, actor, action, target, detail, created_at: new Date().toISOString()
    });
  }

  async function issueCommand(installId, action, extra = {}, actor = 'company') {
    if (!ACTIONS.includes(action)) throw new Error('Unknown command action');
    const shop = await store.get('shop:' + installId, null);
    if (!shop) throw new Error('Shop Install ID not registered');
    const seq = await nextSeq('cmd');
    const token = signEntitlement(privateKey, Object.assign({
      action,
      install_id: installId,
      days: 30
    }, extra));
    const cmd = {
      id: seq,
      install_id: installId,
      action,
      token,
      issued_by: actor,
      created_at: new Date().toISOString(),
      acked_at: null,
      ack_ok: null,
      ack_error: null
    };
    await store.set(`cmd:${String(seq).padStart(10, '0')}`, cmd);
    const entitlementDetail = extra.valid_until
      ? `until ${String(extra.valid_until).slice(0, 10)}`
      : `${Number(extra.days) || 30}-day entitlement`;
    await audit(actor, action, installId, extra.device_id ? `device=${extra.device_id}` : entitlementDetail);
    return cmd;
  }

  function requireDevice(req, res, next) {
    const token = String(req.headers['x-pos-token'] || '');
    const installId = String(req.headers['x-install-id'] || '');
    if (!token || !installId) return res.status(401).json({ error: 'Device token and Install ID required' });
    store.get('shop:' + installId).then(shop => {
      if (!shop || shop.hub_token !== token) return res.status(401).json({ error: 'Unknown device' });
      req.shop = shop;
      req.deviceId = String(req.headers['x-device-id'] || 'pc');
      next();
    }).catch(e => res.status(500).json({ error: e.message }));
  }

  function validLanUrl(value) {
    const raw = String(value || '').trim();
    if (!raw || raw.length > 200) return '';
    try {
      const u = new URL(raw);
      return ['http:', 'https:'].includes(u.protocol) ? raw : '';
    } catch (e) {
      return '';
    }
  }

  // ─── HEALTH & COMPANY AUTH ──────────────────────────────────────────────────

  app.get('/api/health', (req, res) => {
    res.json({ ok: true, service: 'crown-grove-hub', backend: store.backend, time: new Date().toISOString() });
  });

  function resolveCompanyUserId(user_id) {
    const clean = String(user_id || '').trim();
    if (!clean) return '';
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (emailPattern.test(clean)) {
      const companyEmail = process.env.COMPANY_EMAIL || '';
      if (!companyEmail || clean.toLowerCase() !== companyEmail.toLowerCase()) return '';
      return process.env.COMPANY_USER_ID || 'crownandgrove';
    }
    return clean;
  }

  app.post('/api/company/setup', async (req, res) => {
    const body = req.body || {};
    const info = await companyAuth.setupInfo(resolveCompanyUserId(body.user_id), body.password);
    if (!info) return res.status(401).json({ error: 'Invalid company ID or password' });
    res.json(info);
  });

  app.post('/api/company/login', async (req, res) => {
    const { user_id, password } = req.body || {};
    if (typeof user_id !== 'string' || !user_id.trim() || !password) {
      return res.status(400).json({ error: 'Company ID or email and password required' });
    }
    // Accept username or email (case-insensitive for email)
    const cfgUserId = resolveCompanyUserId(user_id);
    if (!cfgUserId) {
      return res.status(401).json({ error: 'Invalid company ID, email or password' });
    }
    const session = await companyAuth.login(cfgUserId, password);
    if (!session) return res.status(401).json({ error: 'Invalid company ID, email or password' });
    await audit(session.user_id, 'COMPANY_LOGIN', 'hub', 'password verified');
    res.json(session);
  });

  app.post('/api/company/forgot-password', async (req, res) => {
    const { user_id } = req.body || {};
    const companyEmail = process.env.COMPANY_EMAIL || '';
    if (user_id !== undefined && user_id !== null && String(user_id).trim()) {
      const resolved = resolveCompanyUserId(user_id);
      if (!resolved) return res.json({ ok: true, online: false });
    }
    if (!companyEmail || !isEmailResetConfigured()) {
      return res.json({ ok: true, online: false });
    }
    const issued = await companyAuth.issueResetCode();
    if (!issued.ok) return res.status(429).json({ error: issued.error });
    try {
      await sendResetEmail({ to: companyEmail, code: issued.code, username: process.env.COMPANY_USER_ID || 'crownandgrove', expiresMinutes: 10 });
      res.json({ ok: true, online: true });
    } catch (e) {
      console.error('Hub password reset email failed:', e.message);
      res.status(502).json({ error: 'Could not send reset email — check SMTP configuration' });
    }
  });

  app.post('/api/company/reset-password', async (req, res) => {
    const { code, password } = req.body || {};
    if (typeof code !== 'string' || !/^\d{6}$/.test(code.trim()) ||
        typeof password !== 'string' || password.length < 8 || password.length > 1024) {
      return res.status(400).json({ error: '6-digit code and a new password (8+ characters) are required' });
    }
    const result = await companyAuth.redeemResetCode(code, password);
    if (!result.ok) return res.status(400).json({ error: 'Invalid or expired reset code' });
    await audit('company', 'COMPANY_PASSWORD_RESET', 'hub', 'password reset via emailed code');
    res.json({ ok: true });
  });

  // ─── COMPANY: SHOPS & ACTIVATION ────────────────────────────────────────────

  app.get('/api/company/shops', companyAuth.requireCompany, async (req, res) => {
    const rows = await store.list('shop:');
    const shops = rows.map(r => r.value).map(s => ({
      install_id: s.install_id,
      branch_id: s.branch_id,
      branch_name: s.branch_name,
      devices: s.devices,
      license_status: s.license_status || 'awaiting_activation',
      activated_until: s.activated_until || null,
      apk_paired: s.apk_paired || {},
      version: s.version || null,
      lan_url: s.lan_url || null,
      last_seen: s.last_seen || null,
      created_at: s.created_at
    }));
    res.json(shops);
  });

  app.post('/api/company/shops', companyAuth.requireCompany, async (req, res) => {
    const installId = String((req.body && req.body.install_id || '').trim());
    const branchId = String((req.body && req.body.branch_id || 'branch-1').trim());
    const branchName = String((req.body && req.body.branch_name || branchId).trim());
    if (!/^[a-f0-9]{16}$/.test(installId)) return res.status(400).json({ error: 'Install ID must be 16 hex characters' });
    const existing = await store.get('shop:' + installId, null);
    if (existing) return res.status(409).json({ error: 'Install ID already registered', shop: existing });
    const shop = {
      install_id: installId,
      branch_id: branchId,
      branch_name: branchName,
      hub_token: crypto.randomBytes(24).toString('hex'),
      devices: {},
      license_status: 'awaiting_activation',
      activated_until: null,
      apk_paired: {},
      version: null,
      last_seen: null,
      created_at: new Date().toISOString()
    };
    await store.set('shop:' + installId, shop);
    await audit(req.company.user_id, 'SHOP_REGISTERED', installId, `${branchId} / ${branchName}`);
    res.status(201).json(shop);
  });

  app.put('/api/company/shops/:installId', companyAuth.requireCompany, async (req, res) => {
    const shop = await store.get('shop:' + req.params.installId, null);
    if (!shop) return res.status(404).json({ error: 'Shop not found' });
    if (req.body.branch_name) shop.branch_name = String(req.body.branch_name).trim();
    if (req.body.branch_id) shop.branch_id = String(req.body.branch_id).trim();
    await store.set('shop:' + shop.install_id, shop);
    await audit(req.company.user_id, 'SHOP_UPDATED', shop.install_id, `${shop.branch_id} / ${shop.branch_name}`);
    res.json(shop);
  });

  for (const action of ['ACTIVATE', 'RENEW', 'SUSPEND', 'REVOKE', 'PAIR_APK']) {
    app.post('/api/company/shops/:installId/' + action.toLowerCase(), companyAuth.requireCompany, async (req, res) => {
      try {
        const extra = {};
        if (req.body && req.body.device_id) extra.device_id = String(req.body.device_id);
        if (req.body && req.body.days) extra.days = Number(req.body.days);
        if ((action === 'ACTIVATE' || action === 'RENEW') && req.body && (req.body.valid_until || req.body.date)) {
          const raw = String(req.body.valid_until || req.body.date).trim();
          // A plain date (YYYY-MM-DD) means the licence is valid through the end of that UTC day.
          const parsed = /^\d{4}-\d{2}-\d{2}$/.test(raw)
            ? new Date(raw + 'T23:59:59.999Z')
            : new Date(raw);
          if (!raw || isNaN(parsed.getTime())) throw new Error('Invalid activation expiry date');
          if (parsed.getTime() <= Date.now()) throw new Error('Activation expiry date must be in the future');
          extra.valid_until = parsed.toISOString();
          delete extra.days;
        }
        if (action === 'PAIR_APK' && !extra.device_id) extra.device_id = 'apk-' + crypto.randomBytes(4).toString('hex');
        const cmd = await issueCommand(req.params.installId, action, extra, req.company.user_id);
        const validUntil = (action === 'ACTIVATE' || action === 'RENEW')
          ? (extra.valid_until || new Date(Date.now() + (Number(extra.days) || 30) * 86400000).toISOString())
          : null;
        res.status(201).json({ ok: true, command_id: cmd.id, action, token: cmd.token, valid_until: validUntil });
      } catch (e) {
        res.status(400).json({ error: e.message });
      }
    });
  }

  app.get('/api/company/commands', companyAuth.requireCompany, async (req, res) => {
    const rows = await store.list('cmd:');
    res.json(rows.map(r => r.value).reverse().slice(0, 200));
  });

  app.get('/api/company/audit', companyAuth.requireCompany, async (req, res) => {
    const rows = await store.list('audit:');
    res.json(rows.map(r => r.value).reverse().slice(0, 200));
  });

  // ─── COMPANY: ROLL-UP LEDGER & DASHBOARD ────────────────────────────────────

  app.get('/api/company/ledger', companyAuth.requireCompany, async (req, res) => {
    const events = (await store.list('event:')).map(r => r.value);
    const shops = (await store.list('shop:')).map(r => r.value);
    const branches = {};
    for (const s of shops) {
      branches[s.branch_id] = {
        branch_id: s.branch_id,
        branch_name: s.branch_name,
        sales: 0, cash: 0, mpesa: 0, expenses: 0, salaries: 0, profit: 0,
        event_count: 0
      };
    }
    for (const ev of events) {
      const b = branches[ev.branch_id] || (branches[ev.branch_id] = {
        branch_id: ev.branch_id, branch_name: ev.branch_id,
        sales: 0, cash: 0, mpesa: 0, expenses: 0, salaries: 0, profit: 0, event_count: 0
      });
      const p = ev.payload || {};
      b.event_count++;
      if (ev.event_type === 'sale') {
        b.sales += Number(p.total || 0);
        for (const t of (p.payments || [])) {
          if (t.method === 'cash') b.cash += Number(t.amount || 0);
          if (t.method === 'mpesa') b.mpesa += Number(t.amount || 0);
        }
      } else if (ev.event_type === 'expense') {
        b.expenses += Number(p.amount || 0);
      } else if (ev.event_type === 'expense_void') {
        b.expenses -= Number(p.amount || 0);
      } else if (ev.event_type === 'salary') {
        b.salaries += Number(p.amount || 0);
      } else if (ev.event_type === 'salary_void') {
        b.salaries -= Number(p.amount || 0);
      }
    }
    const branchList = Object.values(branches);
    for (const b of branchList) b.profit = b.sales - b.expenses - b.salaries;
    res.json({
      branches: branchList,
      totals: {
        sales: branchList.reduce((s, b) => s + b.sales, 0),
        cash: branchList.reduce((s, b) => s + b.cash, 0),
        mpesa: branchList.reduce((s, b) => s + b.mpesa, 0),
        expenses: branchList.reduce((s, b) => s + b.expenses, 0),
        salaries: branchList.reduce((s, b) => s + b.salaries, 0),
        profit: branchList.reduce((s, b) => s + b.profit, 0)
      },
      // Only financial roll-up fields leave a branch: no staff names, product
      // names, prices, stock levels or customer details.
      recent_events: events.reverse().slice(0, 100).map(ev => ({
        id: ev.id,
        branch_id: ev.branch_id,
        event_type: ev.event_type,
        amount: Number((ev.payload || {}).total || (ev.payload || {}).amount || 0),
        created_at: ev.created_at
      }))
    });
  });

  // ─── COMPANY: SIGNED UPDATE MANIFESTS ───────────────────────────────────────

  app.post('/api/company/updates', companyAuth.requireCompany, async (req, res) => {
    const { version, filename, sha256, size, notes, rollout_percent } = req.body || {};
    if (!version || !/^[A-Za-z0-9._-]{1,40}$/.test(String(version))) return res.status(400).json({ error: 'Invalid version' });
    if (!sha256 || !/^[a-f0-9]{64}$/i.test(String(sha256))) return res.status(400).json({ error: 'Package SHA256 required' });
    const signature = crypto.sign(null,
      Buffer.from(`CROWN-GROVE-UPDATE|${version}|${filename || ''}|${sha256}|${size || 0}`, 'utf8'),
      crypto.createPrivateKey({ key: Buffer.from(privateKey, 'base64'), format: 'der', type: 'pkcs8' })
    ).toString('base64');
    const update = {
      version: String(version), filename: String(filename || ''), sha256: String(sha256).toLowerCase(),
      size: Number(size || 0), notes: String(notes || ''),
      rollout_percent: Math.min(100, Math.max(0, Number(rollout_percent === undefined ? 100 : rollout_percent))),
      signature, created_at: new Date().toISOString()
    };
    await store.set('update:' + update.version, update);
    await audit(req.company.user_id, 'UPDATE_PUBLISHED', update.version, `${update.filename} (${update.rollout_percent}%)`);
    res.status(201).json(update);
  });

  app.get('/api/company/updates', companyAuth.requireCompany, async (req, res) => {
    res.json((await store.list('update:')).map(r => r.value).reverse());
  });

  // ─── POS DEVICE ENDPOINTS (OUTBOUND POLLING) ────────────────────────────────

  app.get('/api/pos/commands', requireDevice, async (req, res) => {
    const installId = req.shop.install_id;
    const all = (await store.list('cmd:')).map(r => r.value);
    const pending = all.filter(c => c.install_id === installId && c.acked_at === null);
    res.json({ commands: pending.map(c => ({ id: c.id, action: c.action, token: c.token })) });
  });

  app.post('/api/pos/commands/ack', requireDevice, async (req, res) => {
    const installId = req.shop.install_id;
    const acks = Array.isArray(req.body && req.body.acks) ? req.body.acks : [];
    for (const a of acks) {
      const key = `cmd:${String(a.id).padStart(10, '0')}`;
      const cmd = await store.get(key, null);
      if (!cmd || cmd.install_id !== installId) continue;
      cmd.acked_at = new Date().toISOString();
      cmd.ack_ok = !!a.ok;
      cmd.ack_error = a.error || null;
      await store.set(key, cmd);
    }
    req.shop.last_seen = new Date().toISOString();
    req.shop.license_status = (req.body && req.body.license_status) || req.shop.license_status;
    if (req.body && req.body.version) req.shop.version = String(req.body.version);
    const ackLanUrl = validLanUrl(req.body && req.body.lan_url);
    if (ackLanUrl) req.shop.lan_url = ackLanUrl;
    if (!req.shop.devices[req.deviceId]) req.shop.devices[req.deviceId] = { first_seen: new Date().toISOString() };
    req.shop.devices[req.deviceId].last_seen = new Date().toISOString();
    const publicKey = options.publicKey || process.env.POS_PUBLIC_KEY ||
      (() => { try { return JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'company-public.key.json'), 'utf8')).public_key_base64; } catch (e) { return ''; } })();
    for (const a of acks) {
      if (!a.ok) continue;
      const cmd = await store.get(`cmd:${String(a.id).padStart(10, '0')}`, null);
      if (!cmd || cmd.install_id !== installId) continue;
      const parsed = publicKey ? verifyEntitlement(publicKey, cmd.token) : null;
      if (parsed && (parsed.action === 'ACTIVATE' || parsed.action === 'RENEW')) {
        req.shop.activated_until = parsed.valid_until;
        req.shop.license_status = 'licensed';
      }
    }
    await store.set('shop:' + installId, req.shop);
    res.json({ ok: true, acked: acks.length, license_status: req.shop.license_status });
  });

  app.post('/api/pos/sync', requireDevice, async (req, res) => {
    const events = Array.isArray(req.body && req.body.events) ? req.body.events : [];
    let ackUpTo = 0;
    for (const ev of events) {
      if (!ev || !['sale', 'expense', 'expense_void', 'salary', 'salary_void'].includes(ev.event_type)) continue;
      const id = await nextSeq('event');
      await store.set(`event:${String(id).padStart(10, '0')}`, {
        id,
        install_id: req.shop.install_id,
        branch_id: req.shop.branch_id,
        event_type: ev.event_type,
        payload: ev.payload || {},
        local_id: ev.id || null,
        created_at: ev.created_at || new Date().toISOString(),
        received_at: new Date().toISOString()
      });
      ackUpTo = Math.max(ackUpTo, Number(ev.id || 0));
    }
    req.shop.last_seen = new Date().toISOString();
    const syncLanUrl = validLanUrl(req.body && req.body.lan_url);
    if (syncLanUrl) req.shop.lan_url = syncLanUrl;
    await store.set('shop:' + req.shop.install_id, req.shop);
    res.json({ ok: true, ack_up_to: ackUpTo, received: events.length });
  });

  app.get('/api/pos/updates', requireDevice, async (req, res) => {
    const updates = (await store.list('update:')).map(r => r.value).reverse();
    const selected = updates.find(u => u.rollout_percent >= 100) || null;
    res.json({ update: selected });
  });

  // ─── SHOP SWITCHING (Admin / System across both shops) ──────────────────────
  // Only branch identity and LAN address are shared between shops. The hub
  // issues single-use, short-lived tickets so the target shop can confirm the
  // user was authorised by the shop they came from.

  const SWITCH_TICKET_TTL_MS = 2 * 60 * 1000;

  app.get('/api/pos/shops', requireDevice, async (req, res) => {
    // Only branch identity is shared between shops. Install IDs and LAN
    // addresses stay private and are supplied by the hub only when an actual
    // switch ticket is issued.
    const shops = (await store.list('shop:')).map(r => r.value).map(s => ({
      branch_id: s.branch_id,
      branch_name: s.branch_name,
      license_status: s.license_status || 'awaiting_activation'
    }));
    res.json({ shops });
  });

  app.post('/api/pos/switch-ticket', requireDevice, async (req, res) => {
    try {
      const username = String((req.body && req.body.username) || '').trim();
      const toBranchId = String((req.body && req.body.to_branch_id) || '').trim();
      if (!username || username.length > 100) return res.status(400).json({ error: 'Username required' });
      if (!toBranchId) return res.status(400).json({ error: 'Target branch required' });
      const shops = (await store.list('shop:')).map(r => r.value);
      const target = shops.find(s => s.branch_id === toBranchId && s.install_id !== req.shop.install_id);
      if (!target) return res.status(404).json({ error: 'Target shop not found' });
      if (!target.lan_url) return res.status(400).json({ error: 'Target shop has not reported its LAN address yet' });
      const ticket = crypto.randomBytes(24).toString('hex');
      const now = Date.now();
      await store.set('switch:' + ticket, {
        ticket,
        username,
        from_install_id: req.shop.install_id,
        from_branch_id: req.shop.branch_id,
        to_install_id: target.install_id,
        to_branch_id: target.branch_id,
        issued_at: new Date(now).toISOString(),
        expires_at: now + SWITCH_TICKET_TTL_MS,
        redeemed_at: null
      });
      await audit(req.shop.branch_id, 'SHOP_SWITCH_TICKET', target.install_id,
        `${username}: ${req.shop.branch_id} -> ${target.branch_id}`);
      res.status(201).json({
        ticket,
        url: target.lan_url,
        branch_id: target.branch_id,
        branch_name: target.branch_name
      });
    } catch (e) {
      res.status(500).json({ error: e.message });
    }
  });

  app.post('/api/pos/switch-ticket/redeem', requireDevice, async (req, res) => {
    try {
      const ticket = String((req.body && req.body.ticket) || '').trim();
      if (!/^[a-f0-9]{48}$/.test(ticket)) return res.status(400).json({ error: 'Invalid switch ticket' });
      const rec = await store.get('switch:' + ticket, null);
      const now = Date.now();
      if (!rec || rec.to_install_id !== req.shop.install_id || rec.redeemed_at || !rec.expires_at || rec.expires_at <= now) {
        return res.status(400).json({ error: 'Invalid, expired or already used switch ticket' });
      }
      rec.redeemed_at = new Date(now).toISOString();
      await store.set('switch:' + ticket, rec);
      res.json({ username: rec.username, from_branch_id: rec.from_branch_id, to_branch_id: rec.to_branch_id });
    } catch (e) {
      res.status(500).json({ error: e.message });
    }
  });

  // ── APK ANYWHERE-ACCESS RELAY ─────────────────────────────────────────────
  // Each shop POS keeps ONE outbound WebSocket to the hub (see relay.js on
  // the POS). When the paired Android app is used remotely, it calls
  // /r/<branch_id>/api/... here; the request is piped into that shop's
  // socket and executed by the POS itself on its own loopback, with the
  // caller's own session token. The hub relays bytes only: it never runs
  // shop logic, and all auth, permissions and licence rules stay on the POS.
  const wss = new WebSocketServer({ noServer: true });
  const relays = new Map();   // branch_id -> connected POS socket
  const pending = new Map();  // relay request id -> { res, timer }

  async function verifyRelayDevice(installId, token) {
    if (!installId || !token) return null;
    const shop = await store.get('shop:' + String(installId));
    if (!shop || shop.hub_token !== token) return null;
    return shop;
  }

  // Attach to a real HTTP server: routes WebSocket upgrades for the relay.
  function attachRelayServer(server) {
    server.on('upgrade', (req, socket, head) => {
      let url;
      try { url = new URL(req.url, 'http://localhost'); } catch (e) { socket.destroy(); return; }
      if (url.pathname !== '/api/pos/relay') { socket.destroy(); return; }
      verifyRelayDevice(url.searchParams.get('install_id'), url.searchParams.get('token')).then(shop => {
        if (!shop) {
          socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
          socket.destroy();
          return;
        }
        wss.handleUpgrade(req, socket, head, (ws) => {
          relays.set(shop.branch_id, ws);
          try { ws.send(JSON.stringify({ v: 1, type: 'hello', branch_id: shop.branch_id })); } catch (e) {}
          ws.on('close', () => { if (relays.get(shop.branch_id) === ws) relays.delete(shop.branch_id); });
          ws.on('error', () => {});
          ws.on('message', (data) => {
            let msg = null;
            try { msg = JSON.parse(data.toString()); } catch (e) { return; }
            if (!msg || !msg.id) return;
            const waiter = pending.get(msg.id);
            if (!waiter) return;
            clearTimeout(waiter.timer);
            pending.delete(msg.id);
            waiter.res.status(Number(msg.status) || 502)
              .set('Content-Type', 'application/json; charset=utf-8')
              .send(typeof msg.body === 'string' ? msg.body : JSON.stringify(msg.body === undefined ? null : msg.body));
          });
        });
      }).catch(() => socket.destroy());
    });
  }

  app.all('/r/:branchId/api/*', (req, res) => {
    // The Android webview runs on https://localhost, so relay calls are
    // cross-origin: answer CORS for it.
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Auth-Token, Authorization');
    res.setHeader('Access-Control-Max-Age', '600');
    if (req.method === 'OPTIONS') return res.status(204).end();

    const ws = relays.get(String(req.params.branchId || ''));
    if (!ws || ws.readyState !== 1) {
      return res.status(503).json({ error: 'That shop is not connected to the hub right now' });
    }
    const id = crypto.randomUUID();
    const envelope = {
      v: 1,
      id,
      method: req.method,
      path: '/api/' + String(req.params[0] || ''),
      headers: {
        'content-type': req.headers['content-type'] || 'application/json',
        'x-auth-token': req.headers['x-auth-token'] || ''
      }
    };
    if (!['GET', 'HEAD'].includes(req.method)) envelope.body = JSON.stringify(req.body || {});
    const timer = setTimeout(() => {
      if (pending.delete(id)) res.status(504).json({ error: 'The shop POS did not answer in time' });
    }, 30000);
    pending.set(id, { res, timer });
    try {
      ws.send(JSON.stringify(envelope));
    } catch (e) {
      clearTimeout(timer);
      pending.delete(id);
      res.status(502).json({ error: 'Relay delivery failed' });
    }
  });

  // Company dashboard (static HTML)
  app.use(express.static(path.join(__dirname, 'public')));

  return { app, store, companyAuth, issueCommand, audit, attachRelayServer, relays };
}

if (require.main === module) {
  const http = require('http');
  createHub().then(({ app, attachRelayServer }) => {
    const server = http.createServer(app);
    attachRelayServer(server);
    server.listen(PORT, () => console.log(`Crown and Grove Hub listening on :${PORT} (relay enabled)`));
  }).catch(err => {
    console.error('Hub startup failed:', err);
    process.exit(1);
  });
}

module.exports = { createHub };
