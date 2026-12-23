// Close the Deal cloud account & save backup API (Cloudflare Pages Function + free D1).
// Uses the same D1 binding named DB as /api/e.
// Supports:
//   POST /api/cloud { op: "signup", name, email, password, snapshot? }
//   POST /api/cloud { op: "login",  email, password }
//   POST /api/cloud { op: "push",   token, snapshot }
//   POST /api/cloud { op: "pull",   token }
//   POST /api/cloud { op: "logout", token }
//   GET  /api/cloud -> health check (never leaks user data)
//
// Security:
// - Passwords salted (16 bytes) and hashed with PBKDF2-SHA256 (100,000 iterations) via Web Crypto API.
// - Session tokens are 32 cryptographically random bytes; only SHA-256(token) is stored in D1.
// - Strict body size caps protect Worker memory & fit inside D1's 2 MB per-row limit.
// - Constant-time digest comparisons prevent timing attacks.

const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
};
const J = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: JSON_HEADERS });

const MAX_BODY_BYTES = 1_900_000;      // ~1.9 MB hard cap before JSON.parse
const MAX_SNAPSHOT_CHARS = 1_650_000;  // safely under D1's 2 MB single-value limit
const PBKDF2_ITERS = 100_000;
const SESSION_TTL_MS = 180 * 86_400_000; // 180 days so returning players stay signed in
const EMAIL_RE = /^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,24}$/;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS ctd_accounts (
    email TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    pw_salt TEXT NOT NULL,
    pw_hash TEXT NOT NULL,
    pw_iters INTEGER NOT NULL DEFAULT 100000,
    snapshot TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS ctd_sessions (
    token_hash TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ctd_sessions_email ON ctd_sessions(email)`,
  `CREATE INDEX IF NOT EXISTS idx_ctd_sessions_exp ON ctd_sessions(expires_at)`,
];

let schemaReady = false;
async function init(db) {
  if (schemaReady) return;
  for (const sql of SCHEMA) {
    await db.prepare(sql).run();
  }
  schemaReady = true;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) return new Uint8Array(0);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function sha256Hex(str) {
  const data = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
}

async function hashPassword(password, saltBytes, iters = PBKDF2_ITERS) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations: iters, hash: 'SHA-256' },
    key,
    256
  );
  return new Uint8Array(bits);
}

async function createSession(db, email) {
  const rawTokenBytes = crypto.getRandomValues(new Uint8Array(32));
  const token = bytesToHex(rawTokenBytes);
  const tokenHash = await sha256Hex(token);
  const now = Date.now();
  await db
    .prepare('INSERT INTO ctd_sessions (token_hash, email, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .bind(tokenHash, email, now, now + SESSION_TTL_MS)
    .run();
  // Lightweight occasional cleanup of expired sessions so the table stays lean at scale
  if (rawTokenBytes[0] === 0) {
    await db
      .prepare('DELETE FROM ctd_sessions WHERE expires_at < ?')
      .bind(now)
      .run()
      .catch(() => {});
  }
  return token;
}

function sanitizeSnapshot(raw) {
  if (raw == null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) return null;
  let str;
  try {
    str = JSON.stringify(raw);
  } catch {
    return null;
  }
  if (str.length > MAX_SNAPSHOT_CHARS) {
    return { tooBig: true };
  }
  return str;
}

function parseSnapshot(str) {
  if (!str) return null;
  try {
    return JSON.parse(str);
  } catch {
    return null;
  }
}

export async function onRequestGet({ env }) {
  return J({ ok: true, configured: Boolean(env && env.DB) });
}

export async function onRequestPost({ request, env }) {
  if (!env || !env.DB) {
    return J({ error: 'not_configured', message: 'Cloud backup database is not configured yet.' }, 503);
  }

  let body;
  try {
    const cl = Number(request.headers.get('content-length') || 0);
    if (cl > MAX_BODY_BYTES) return J({ error: 'too_big', message: 'Save data is too large.' }, 413);
    const text = await request.text();
    if (text.length > MAX_BODY_BYTES) return J({ error: 'too_big', message: 'Save data is too large.' }, 413);
    body = JSON.parse(text);
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return J({ error: 'bad_request', message: 'Invalid request body.' }, 400);
    }
  } catch {
    return J({ error: 'bad_request', message: 'Could not read request.' }, 400);
  }

  const op = String(body.op || '').toLowerCase();
  const db = env.DB;

  try {
    await init(db);

    if (op === 'signup') {
      const name = String(body.name || '').trim().slice(0, 80);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');

      if (!name) return J({ error: 'bad_name', message: 'Please enter your name.' }, 400);
      if (!EMAIL_RE.test(email)) return J({ error: 'bad_email', message: 'Please enter a valid email address.' }, 400);
      if (password.length < 8 || password.length > 200) {
        return J({ error: 'weak_password', message: 'Your password needs at least 8 characters.' }, 400);
      }

      const snap = sanitizeSnapshot(body.snapshot);
      if (snap && snap.tooBig) {
        return J({ error: 'too_big', message: 'Save data is too large to back up.' }, 413);
      }

      const existing = await db.prepare('SELECT email FROM ctd_accounts WHERE email = ?').bind(email).first();
      if (existing) {
        return J({ error: 'exists', message: 'An account with this email already exists. Sign in instead.' }, 409);
      }

      const salt = crypto.getRandomValues(new Uint8Array(16));
      const hash = await hashPassword(password, salt, PBKDF2_ITERS);
      const now = Date.now();

      try {
        await db
          .prepare(
            'INSERT INTO ctd_accounts (email, name, pw_salt, pw_hash, pw_iters, snapshot, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
          )
          .bind(email, name, bytesToHex(salt), bytesToHex(hash), PBKDF2_ITERS, snap, now, now)
          .run();
      } catch (err) {
        // Race-condition safety when two simultaneous signups use the same email
        if (/UNIQUE/i.test(String(err && err.message))) {
          return J({ error: 'exists', message: 'An account with this email already exists. Sign in instead.' }, 409);
        }
        throw err;
      }

      const token = await createSession(db, email);
      return J({ token, name, email, snapshot: parseSnapshot(snap) });
    }

    if (op === 'login') {
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');

      if (!EMAIL_RE.test(email) || !password || password.length > 200) {
        return J({ error: 'bad_login', message: 'That email and password do not match.' }, 401);
      }

      const acct = await db
        .prepare('SELECT email, name, pw_salt, pw_hash, pw_iters, snapshot FROM ctd_accounts WHERE email = ?')
        .bind(email)
        .first();

      if (!acct) {
        return J({ error: 'bad_login', message: 'That email and password do not match.' }, 401);
      }

      const salt = hexToBytes(acct.pw_salt);
      const expected = hexToBytes(acct.pw_hash);
      const iters = Math.min(Math.max(Number(acct.pw_iters) || PBKDF2_ITERS, 10_000), 100_000);
      const actual = await hashPassword(password, salt, iters);

      if (!timingSafeEqual(actual, expected)) {
        return J({ error: 'bad_login', message: 'That email and password do not match.' }, 401);
      }

      const token = await createSession(db, acct.email);
      return J({
        token,
        name: acct.name,
        email: acct.email,
        snapshot: parseSnapshot(acct.snapshot),
      });
    }

    if (op === 'push') {
      const token = String(body.token || '');
      if (!/^[a-f0-9]{64}$/i.test(token)) {
        return J({ error: 'unauthorized' }, 401);
      }
      const tokenHash = await sha256Hex(token);
      const now = Date.now();
      const sess = await db
        .prepare('SELECT email, expires_at FROM ctd_sessions WHERE token_hash = ?')
        .bind(tokenHash)
        .first();

      if (!sess || sess.expires_at < now) {
        if (sess) {
          await db.prepare('DELETE FROM ctd_sessions WHERE token_hash = ?').bind(tokenHash).run().catch(() => {});
        }
        return J({ error: 'unauthorized' }, 401);
      }

      const snap = sanitizeSnapshot(body.snapshot);
      if (snap && snap.tooBig) {
        return J({ error: 'too_big', message: 'Save data is too large to back up.' }, 413);
      }
      if (!snap) {
        return J({ ok: true });
      }

      await db
        .prepare('UPDATE ctd_accounts SET snapshot = ?, updated_at = ? WHERE email = ?')
        .bind(snap, now, sess.email)
        .run();

      return J({ ok: true, updatedAt: now });
    }

    if (op === 'pull') {
      const token = String(body.token || '');
      if (!/^[a-f0-9]{64}$/i.test(token)) {
        return J({ error: 'unauthorized' }, 401);
      }
      const tokenHash = await sha256Hex(token);
      const now = Date.now();
      const sess = await db
        .prepare('SELECT email, expires_at FROM ctd_sessions WHERE token_hash = ?')
        .bind(tokenHash)
        .first();
      if (!sess || sess.expires_at < now) {
        return J({ error: 'unauthorized' }, 401);
      }
      const acct = await db
        .prepare('SELECT email, name, snapshot, updated_at FROM ctd_accounts WHERE email = ?')
        .bind(sess.email)
        .first();
      if (!acct) return J({ error: 'unauthorized' }, 401);
      return J({
        name: acct.name,
        email: acct.email,
        snapshot: parseSnapshot(acct.snapshot),
        updatedAt: acct.updated_at,
      });
    }

    if (op === 'logout') {
      const token = String(body.token || '');
      if (/^[a-f0-9]{64}$/i.test(token)) {
        const tokenHash = await sha256Hex(token);
        await db.prepare('DELETE FROM ctd_sessions WHERE token_hash = ?').bind(tokenHash).run().catch(() => {});
      }
      return J({ ok: true });
    }

    return J({ error: 'bad_op', message: 'Unknown operation.' }, 400);
  } catch (err) {
    return J({ error: 'server', message: 'Could not reach your cloud account right now. Please try again.' }, 500);
  }
}

export const onRequest = () => J({ error: 'method' }, 405);
