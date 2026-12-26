// Company ID authentication for Crown and Grove staff.
// Username or email + password. No MFA / TOTP required.
// Online password reset uses a 6-digit code emailed to COMPANY_EMAIL.

const crypto = require('crypto');
const { hashPassword, verifyPassword } = require('../auth');

const RESET_TTL_MS = 10 * 60 * 1000;
const RESET_COOLDOWN_MS = 60 * 1000;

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
    if (process.env.COMPANY_USER_ID) cfg.user_id = process.env.COMPANY_USER_ID;

    // An env var change on Render always wins. But an emailed password reset
    // must survive an instance restart, so only apply COMPANY_PASSWORD when it
    // differs from the last env value we saw (or on first boot).
    const envPw = process.env.COMPANY_PASSWORD;
    if (envPw && (!cfg.env_password_hash || !verifyPassword(envPw, cfg.env_password_hash).valid)) {
      cfg.env_password_hash = hashPassword(envPw);
      cfg.password_hash = cfg.env_password_hash;
      cfg.password_source = 'env';
      await store.set('company_auth', cfg);
    }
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

  // ─── ONLINE EMAILED PASSWORD RESET ───────────────────────────────────────────

  async function issueResetCode() {
    const prior = await store.get('company_reset', null);
    if (prior && prior.requested_at && Date.now() - prior.requested_at < RESET_COOLDOWN_MS) {
      return { ok: false, error: 'Please wait a minute before requesting another code' };
    }
    const code = String(crypto.randomInt(100000, 1000000));
    await store.set('company_reset', {
      code_hash: hashPassword(code),
      requested_at: Date.now(),
      expires_at: Date.now() + RESET_TTL_MS,
      attempts: 0
    });
    return { ok: true, code };
  }

  async function redeemResetCode(code, newPassword) {
    const rec = await store.get('company_reset', null);
    if (!rec || rec.expires_at <= Date.now() || rec.attempts >= 5 ||
        !verifyPassword(String(code || '').trim(), rec.code_hash).valid) {
      if (rec) {
        rec.attempts = (rec.attempts || 0) + 1;
        await store.set('company_reset', rec);
      }
      return { ok: false };
    }
    const cfg = await loadConfig();
    cfg.password_hash = hashPassword(newPassword);
    cfg.password_source = 'store';
    await store.set('company_auth', cfg);
    await store.delete('company_reset');
    sessions.clear();
    attempts.clear();
    return { ok: true };
  }

  return { login, requireCompany, setupInfo, issueResetCode, redeemResetCode };
}

module.exports = { createCompanyAuth };
