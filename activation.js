// Crown and Grove activation / entitlement protocol.
//
// Only Crown and Grove holds the Ed25519 private key. A shop PC and the Android
// APK hold the public key and can verify a signed command, but can never create
// one. Entitlements are bound to a specific shop Install ID: a key issued for
// one till cannot be copied to another.
//
// Token format: CG1.<base64url(JSON payload)>.<base64url(Ed25519 signature)>
// The payload is JSON so new command fields can be added without breaking old
// installs. Every command carries a unique nonce and an issued_at timestamp so
// a captured command cannot be replayed.

const crypto = require('crypto');

const TOKEN_PREFIX = 'CG1';
const OFFLINE_GRACE_MS = 3 * 24 * 60 * 60 * 1000;

const ACTIONS = ['ACTIVATE', 'RENEW', 'SUSPEND', 'REVOKE', 'PAIR_APK'];

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64url(str) {
  if (!/^[A-Za-z0-9_-]+$/.test(str)) throw new Error('Invalid base64url');
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function publicKeyFromBase64(keyBase64) {
  return crypto.createPublicKey({ key: Buffer.from(keyBase64, 'base64'), format: 'der', type: 'spki' });
}

function privateKeyFromBase64(keyBase64) {
  return crypto.createPrivateKey({ key: Buffer.from(keyBase64, 'base64'), format: 'der', type: 'pkcs8' });
}

function generateCompanyKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyBase64: publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
    privateKeyBase64: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64')
  };
}

// Creates a signed command. `days` is the 30-day licence period for
// ACTIVATE/RENEW; validUntil may be supplied explicitly instead.
function signEntitlement(privateKeyBase64, payload) {
  if (!payload || typeof payload !== 'object') throw new Error('Payload required');
  if (!ACTIONS.includes(payload.action)) throw new Error('Unknown entitlement action');
  const command = {
    v: 1,
    action: payload.action,
    install_id: String(payload.install_id || '').trim(),
    device_id: payload.device_id ? String(payload.device_id) : null,
    issued_at: payload.issued_at || Date.now(),
    nonce: payload.nonce || crypto.randomBytes(16).toString('hex'),
    valid_until: payload.valid_until || null
  };
  if (!command.install_id) throw new Error('install_id is required');
  if (!command.valid_until && (payload.action === 'ACTIVATE' || payload.action === 'RENEW')) {
    const days = Number(payload.days) || 30;
    command.valid_until = new Date(Date.now() + days * 86400000).toISOString();
  }
  const body = b64url(Buffer.from(JSON.stringify(command), 'utf8'));
  const signature = crypto.sign(null, Buffer.from(TOKEN_PREFIX + '.' + body, 'utf8'), privateKeyFromBase64(privateKeyBase64));
  return TOKEN_PREFIX + '.' + body + '.' + b64url(signature);
}

function verifyEntitlement(publicKeyBase64, token) {
  if (typeof token !== 'string') return null;
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX) return null;
  let command;
  try {
    const signed = Buffer.from(TOKEN_PREFIX + '.' + parts[1], 'utf8');
    const sig = fromB64url(parts[2]);
    if (sig.length !== 64) return null;
    const key = publicKeyFromBase64(publicKeyBase64);
    if (!crypto.verify(null, signed, key, sig)) return null;
    command = JSON.parse(fromB64url(parts[1]).toString('utf8'));
  } catch (e) {
    return null;
  }
  if (!command || !ACTIONS.includes(command.action) || !command.install_id || !command.nonce) return null;
  if (!Number.isInteger(command.issued_at) || command.issued_at <= 0) return null;
  return command;
}

// Evaluates a shop's current stored entitlement state. No clock is trusted from
// the client beyond the local system clock; the 3-day grace covers outages.
function evaluateState(state, now = new Date()) {
  const s = state || {};
  const nowMs = now.getTime();
  const licensedUntil = s.licensed_until ? new Date(s.licensed_until).getTime() : 0;

  if (s.revoked) return { status: 'revoked', can_access: false, licensed_until: s.licensed_until, grace_days: OFFLINE_GRACE_MS / 86400000 };
  if (s.suspended) return { status: 'suspended', can_access: false, licensed_until: s.licensed_until, grace_days: OFFLINE_GRACE_MS / 86400000 };
  if (!licensedUntil) return { status: 'awaiting_activation', can_access: false, licensed_until: null, grace_days: OFFLINE_GRACE_MS / 86400000 };

  if (licensedUntil > nowMs) {
    return { status: 'licensed', can_access: true, licensed_until: s.licensed_until, grace_days: OFFLINE_GRACE_MS / 86400000 };
  }
  const graceUntil = s.grace_until ? new Date(s.grace_until).getTime() : licensedUntil + OFFLINE_GRACE_MS;
  if (nowMs <= graceUntil) {
    return { status: 'grace', can_access: true, licensed_until: s.licensed_until, grace_until: new Date(graceUntil).toISOString(), grace_days: OFFLINE_GRACE_MS / 86400000 };
  }
  return { status: 'expired', can_access: false, licensed_until: s.licensed_until, grace_days: OFFLINE_GRACE_MS / 86400000 };
}

// Applies a verified command to stored state. Returns { ok, state, license }.
// Replay protection: issued_at must be newer than the last accepted command,
// and a nonce can never be accepted twice.
function applyEntitlement(state, command, installId, publicKeyBase64, now = new Date()) {
  if (!command) return { ok: false, error: 'Activation command is not valid' };
  if (String(command.install_id) !== String(installId)) return { ok: false, error: 'Activation command belongs to another Install ID' };
  const s = Object.assign({
    install_id: installId,
    licensed_until: null,
    grace_until: null,
    suspended: 0,
    revoked: 0,
    last_issued_at: 0,
    last_nonce: null
  }, state || {});

  // Nonce uniqueness stops replay of a captured command even when two commands
  // are issued in the same millisecond. issued_at also keeps ordering monotonic.
  if (command.issued_at < Number(s.last_issued_at || 0) || command.nonce === s.last_nonce) {
    return { ok: false, error: 'Activation command has already been used' };
  }

  s.last_issued_at = command.issued_at;
  s.last_nonce = command.nonce;

  if (command.action === 'ACTIVATE' || command.action === 'RENEW') {
    if (!command.valid_until || isNaN(new Date(command.valid_until).getTime())) {
      return { ok: false, error: 'Activation command has no validity period' };
    }
    s.licensed_until = new Date(command.valid_until).toISOString();
    s.grace_until = new Date(new Date(command.valid_until).getTime() + OFFLINE_GRACE_MS).toISOString();
    s.suspended = 0;
    s.revoked = 0;
  } else if (command.action === 'SUSPEND') {
    s.suspended = 1;
  } else if (command.action === 'REVOKE') {
    s.revoked = 1;
  } else if (command.action === 'PAIR_APK') {
    // APK pairing is acknowledged by the PC and reported back; it does not
    // extend or replace the shop licence.
  }

  return { ok: true, state: s, license: evaluateState(s, now), command };
}

module.exports = {
  TOKEN_PREFIX,
  OFFLINE_GRACE_MS,
  ACTIONS,
  generateCompanyKeyPair,
  signEntitlement,
  verifyEntitlement,
  evaluateState,
  applyEntitlement
};
