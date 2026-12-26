// Company ID + MFA (TOTP) authentication for Crown and Grove staff.
// Implements RFC 6238 with Node crypto only (no external MFA package).

const crypto = require('crypto');
const { hashPassword, verifyPassword } = require('../auth');

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function generateTotpSecret() {
  const bytes = crypto.randomBytes(20);
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i + 5 <= bits.length; i += 5) {
    out += BASE32[parseInt(bits.slice(i, i + 5), 2)];
  }
  return out;
}

function decodeBase32(str) {
  const clean = String(str || '').toUpperCase().replace(/[\s=-]/g, '');
  let bits = '';
  for (const ch of clean) {
    const idx = BASE32.indexOf(ch);
    if (idx < 0) throw new Error('Invalid base32 secret');
    bits += idx.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

function totpAt(secretBase32, timestampMs = Date.now()) {
  const key = decodeBase32(secretBase32);
  const counter = Math.floor(timestampMs / 30000);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  return String(code % 1000000).padStart(6, '0');
}

function verifyTotp(secretBase32, code, window = 1) {
  const clean = String(code || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return false;
  for (let drift = -window; drift <= window; drift++) {
    const expected = totpAt(secretBase32, Date.now() + drift * 30000);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(clean))) return true;
  }
  return false;
}

function createCompanyAuth(store) {
  const userId = process.env.COMPANY_USER_ID || 'crown-grove';
  async function loadConfig() {
    let cfg = await store.get('company_auth', null);
    if (!cfg) {
      // Never ship a hardcoded company password. If the secret is not configured,
      // generate a one-time random password and print it once on first boot.
      const generated = process.env.COMPANY_PASSWORD || crypto.randomBytes(18).toString('base64url');
      if (!process.env.COMPANY_PASSWORD) {
        console.log('============================================================');
        console.log(' Crown and Grove first-run company password (shown ONCE):');
        console.log(' ' + generated);
        console.log(' Set COMPANY_PASSWORD in the environment to control this.');
        console.log('============================================================');
      }
      cfg = {
        user_id: userId,
        password_hash: hashPassword(generated),
        totp_secret: process.env.COMPANY_TOTP_SECRET || generateTotpSecret(),
        created_at: new Date().toISOString()
      };
      await store.set('company_auth', cfg);
    }
    // Environment overrides always win on Render.
    if (process.env.COMPANY_PASSWORD) cfg.password_hash = hashPassword(process.env.COMPANY_PASSWORD);
    if (process.env.COMPANY_USER_ID) cfg.user_id = process.env.COMPANY_USER_ID;
    if (process.env.COMPANY_TOTP_SECRET) cfg.totp_secret = process.env.COMPANY_TOTP_SECRET;
    return cfg;
  }

  const sessions = new Map();
  const attempts = new Map();
  const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

  function throttled(uid) {
    const rec = attempts.get(uid);
    if (!rec) return false;
    if (rec.until > Date.now()) return true;
    if (rec.until) attempts.delete(uid);
    return false;
  }
  function recordFailure(uid) {
    const rec = attempts.get(uid) || { count: 0, until: 0 };
    rec.count++;
    if (rec.count >= 5) {
      rec.until = Date.now() + 15 * 60 * 1000;
      rec.count = 0;
    }
    attempts.set(uid, rec);
  }
  function clearFailures(uid) { attempts.delete(uid); }

  async function login(uid, password, totp) {
    const cleanUid = String(uid || '');
    if (throttled(cleanUid)) return null;
    const cfg = await loadConfig();
    if (cleanUid !== cfg.user_id) return null;
    if (!verifyPassword(String(password || ''), cfg.password_hash).valid) {
      recordFailure(cleanUid);
      return null;
    }
    if (!verifyTotp(cfg.totp_secret, totp)) {
      recordFailure(cleanUid);
      return null;
    }
    clearFailures(cleanUid);
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { user_id: cfg.user_id, expires_at: Date.now() + SESSION_TTL_MS });
    return { token, user_id: cfg.user_id, expires_at: new Date(Date.now() + SESSION_TTL_MS).toISOString() };
  }

  function requireCompany(req, res, next) {
    const token = String(req.headers['x-company-token'] || req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const session = sessions.get(token);
    if (!session || session.expires_at < Date.now()) {
      return res.status(401).json({ error: 'Company ID and MFA required' });
    }
    req.company = session;
    next();
  }

  // MFA enrolment is protected by the company password: it must never expose
  // the TOTP secret to anonymous callers.
  async function setupInfo(uid, password) {
    const cfg = await loadConfig();
    if (String(uid || '') !== cfg.user_id) return null;
    if (!verifyPassword(String(password || ''), cfg.password_hash).valid) return null;
    return {
      user_id: cfg.user_id,
      mfa_required: true,
      otpauth_uri: `otpauth://totp/Crown%20and%20Grove:${encodeURIComponent(cfg.user_id)}?secret=${cfg.totp_secret}&issuer=Crown%20and%20Grove&algorithm=SHA1&digits=6&period=30`
    };
  }

  return { login, requireCompany, setupInfo, generateTotpSecret, totpAt, verifyTotp };
}

module.exports = { createCompanyAuth, generateTotpSecret, totpAt, verifyTotp };
