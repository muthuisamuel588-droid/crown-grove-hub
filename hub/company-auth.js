// Company ID authentication for Crown and Grove staff.
// Username or email + password. No MFA / TOTP required.

const crypto = require('crypto');
const { hashPassword, verifyPassword } = require('../auth');

function createCompanyAuth(store) {
  const userId = process.env.COMPANY_USER_ID || 'crownandgrove';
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
        created_at: new Date().toISOString()
      };
      await store.set('company_auth', cfg);
    }
    // Environment overrides always win on Render.
    if (process.env.COMPANY_PASSWORD) cfg.password_hash = hashPassword(process.env.COMPANY_PASSWORD);
    if (process.env.COMPANY_USER_ID) cfg.user_id = process.env.COMPANY_USER_ID;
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

  async function login(uid, password) {
    const cleanUid = String(uid || '');
    if (throttled(cleanUid)) return null;
    const cfg = await loadConfig();
    if (cleanUid !== cfg.user_id) return null;
    if (!verifyPassword(String(password || ''), cfg.password_hash).valid) {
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
      return res.status(401).json({ error: 'Company ID and password required' });
    }
    req.company = session;
    next();
  }

  // Credentials can be verified without exposing the stored password hash.
  async function setupInfo(uid, password) {
    const cfg = await loadConfig();
    if (String(uid || '') !== cfg.user_id) return null;
    if (!verifyPassword(String(password || ''), cfg.password_hash).valid) return null;
    return {
      user_id: cfg.user_id,
      mfa_required: false,
      otpauth_uri: null
    };
  }

  return { login, requireCompany, setupInfo };
}

module.exports = { createCompanyAuth };
