const crypto = require('crypto');

// Existing installations used one unsalted, fast SHA-256 hash. New hashes use
// scrypt with a random salt per user; legacy hashes are upgraded after login.
const LEGACY_SALT = 'lorraine-salt-2026';
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LENGTH = 64;

function hashPassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new TypeError('Password must be a non-empty string');
  }
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(password, salt, KEY_LENGTH, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P
  });
  return [
    'scrypt',
    SCRYPT_N,
    SCRYPT_R,
    SCRYPT_P,
    salt.toString('base64'),
    key.toString('base64')
  ].join('$');
}

function equalBuffers(a, b) {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function verifyPassword(password, stored) {
  if (typeof password !== 'string' || typeof stored !== 'string') {
    return { valid: false, needsRehash: false };
  }

  try {
    if (stored.startsWith('scrypt$')) {
      const parts = stored.split('$');
      if (parts.length !== 6) return { valid: false, needsRehash: false };
      const N = Number(parts[1]);
      const r = Number(parts[2]);
      const p = Number(parts[3]);
      // A damaged database must not be able to request unbounded CPU or memory.
      if (!Number.isInteger(N) || N < 1024 || N > 131072 ||
          !Number.isInteger(r) || r < 1 || r > 32 ||
          !Number.isInteger(p) || p < 1 || p > 16) {
        return { valid: false, needsRehash: false };
      }
      const salt = Buffer.from(parts[4], 'base64');
      const expected = Buffer.from(parts[5], 'base64');
      if (salt.length < 16 || expected.length !== KEY_LENGTH) {
        return { valid: false, needsRehash: false };
      }
      const actual = crypto.scryptSync(password, salt, expected.length, { N, r, p });
      const valid = equalBuffers(actual, expected);
      return {
        valid,
        needsRehash: valid && (N !== SCRYPT_N || r !== SCRYPT_R || p !== SCRYPT_P)
      };
    }

    if (!/^[a-f0-9]{64}$/i.test(stored)) {
      return { valid: false, needsRehash: false };
    }
    const legacy = crypto.createHash('sha256').update(password + LEGACY_SALT).digest();
    const valid = equalBuffers(legacy, Buffer.from(stored, 'hex'));
    return { valid, needsRehash: valid };
  } catch (e) {
    return { valid: false, needsRehash: false };
  }
}

module.exports = { hashPassword, verifyPassword };
