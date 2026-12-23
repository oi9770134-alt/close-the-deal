// Close the Deal cloud account & save backup API (Cloudflare Pages Function + free D1).
// Uses the same D1 binding named DB as /api/e.
// Supports:
//   POST /api/cloud { op: "signup", name, email, password, snapshot? }
//   POST /api/cloud { op: "login",  email, password }
//   POST /api/cloud { op: "push",   token, snapshot }
//   POST /api/cloud { op: "pull",   token }
//   POST /api/cloud { op: "logout", token }
//   POST /api/cloud { op: "reset_request", email }          (sends 6-digit email reset code via Resend or Brevo)
//   POST /api/cloud { op: "reset_confirm", email, code, password } (verifies code, resets password, signs user in)
//   GET  /api/cloud -> health check (never leaks user data or secrets)
//
// Optional environment variables for "Forgot password / Email code" reset:
//   RESEND_API_KEY  (or BREVO_API_KEY)
//   EMAIL_FROM      (e.g. "Close the Deal <noreply@yourdomain.com>")
//
// Security:
// - Passwords salted (16 bytes) and hashed with PBKDF2-SHA256 (100,000 iterations) via Web Crypto API.
// - Session tokens are 32 cryptographically random bytes; only SHA-256(token) is stored in D1.
// - Reset codes are 6 cryptographically random digits, salted + SHA-256 hashed, 15-min TTL, max 5 attempts.
// - Lightweight per-isolate rate limiting + D1 cooldown protect against bursts at 100k+ user scale.
// - Strict body size caps protect Worker memory & keep D1 rows lean.
// - Constant-time digest comparisons prevent timing attacks.

const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
};
const J = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: JSON_HEADERS });

const MAX_BODY_BYTES = 950_000;        // lean hard cap before JSON.parse
const MAX_SNAPSHOT_CHARS = 750_000;    // keeps D1 fast & fits 100k+ active users cleanly
const PBKDF2_ITERS = 100_000;
const SESSION_TTL_MS = 180 * 86_400_000; // 180 days so returning players stay signed in
const RESET_TTL_MS = 15 * 60_000;        // 15 minutes
const RESET_COOLDOWN_MS = 60_000;        // 60s between reset emails per account
const RESET_MAX_ATTEMPTS = 5;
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
  `CREATE TABLE IF NOT EXISTS ctd_reset_codes (
    email TEXT PRIMARY KEY,
    code_salt TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_ctd_sessions_email ON ctd_sessions(email)`,
  `CREATE INDEX IF NOT EXISTS idx_ctd_sessions_exp ON ctd_sessions(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_ctd_reset_exp ON ctd_reset_codes(expires_at)`,
];

let schemaReady = false;
async function init(db) {
  if (schemaReady) return;
  for (const sql of SCHEMA) {
    await db.prepare(sql).run();
  }
  schemaReady = true;
}

// Lightweight per-isolate rate limiter (zero extra D1 writes during spikes).
const rateBuckets = new Map();
function allowRate(key, limit, windowMs) {
  const now = Date.now();
  if (rateBuckets.size > 5000) {
    for (const [k, v] of rateBuckets) {
      if (v.reset <= now) rateBuckets.delete(k);
    }
    if (rateBuckets.size > 5000) rateBuckets.clear();
  }
  let entry = rateBuckets.get(key);
  if (!entry || entry.reset <= now) {
    entry = { count: 0, reset: now + windowMs };
    rateBuckets.set(key, entry);
  }
  entry.count += 1;
  return entry.count <= limit;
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

function randomSixDigitCode() {
  // Rejection sampling avoids modulo bias across 000000-999999
  const buf = new Uint32Array(1);
  let num;
  do {
    crypto.getRandomValues(buf);
    num = buf[0];
  } while (num >= 4_294_000_000);
  return String(num % 1_000_000).padStart(6, '0');
}

function emailConfigured(env) {
  return Boolean(env && (env.RESEND_API_KEY || env.BREVO_API_KEY));
}

async function sendResetEmail(env, toEmail, name, code) {
  const fromRaw = String(env.EMAIL_FROM || 'Close the Deal <onboarding@resend.dev>').trim();
  const safeName = String(name || 'Player').replace(/[<>\r\n]/g, '').slice(0, 60);
  const subject = `Your Close the Deal reset code: ${code}`;
  const text = [
    `Hi ${safeName},`,
    '',
    `Use this 6-digit code to reset your Close the Deal password and get back into your saved games from any phone:`,
    '',
    `    ${code}`,
    '',
    `This code expires in 15 minutes.`,
    `If you did not ask for this code, you can ignore this email.`,
    '',
    `— Close the Deal (Habib Digital Institute)`,
  ].join('\n');

  if (env.RESEND_API_KEY) {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ from: fromRaw, to: [toEmail], subject, text }),
    });
    return res.ok;
  }

  if (env.BREVO_API_KEY) {
    const m = fromRaw.match(/^(.*)<([^>]+)>$/);
    const sender = m
      ? { name: m[1].trim().replace(/^"|"$/g, '') || 'Close the Deal', email: m[2].trim() }
      : { name: 'Close the Deal', email: fromRaw };
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': env.BREVO_API_KEY,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        sender,
        to: [{ email: toEmail, name: safeName }],
        subject,
        textContent: text,
      }),
    });
    return res.ok;
  }

  return false;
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
  // Lightweight occasional cleanup of expired sessions & reset codes so tables stay lean at scale
  if (rawTokenBytes[0] < 3) {
    await db.prepare('DELETE FROM ctd_sessions WHERE expires_at < ?').bind(now).run().catch(() => {});
    await db.prepare('DELETE FROM ctd_reset_codes WHERE expires_at < ?').bind(now).run().catch(() => {});
  }
  return token;
}

function compactSnapshot(raw) {
  if (raw == null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out = {
    v: 1,
    profile: raw.profile && typeof raw.profile === 'object' ? raw.profile : null,
    profileAt: Number(raw.profileAt) || 0,
    sessions: {},
    reports: Array.isArray(raw.reports) ? raw.reports.slice(0, 25) : [],
  };
  const srcSessions = raw.sessions && typeof raw.sessions === 'object' && !Array.isArray(raw.sessions)
    ? Object.entries(raw.sessions)
    : [];
  // Keep all active (unended) sessions plus the 10 most recent ended sessions
  const active = [];
  const ended = [];
  for (const [id, sess] of srcSessions) {
    if (!sess || typeof sess !== 'object') continue;
    const clean = { ...sess };
    delete clean._out;
    if (clean.ended) ended.push([id, clean]);
    else active.push([id, clean]);
  }
  ended.sort((a, b) => (Number(b[1]._t) || 0) - (Number(a[1]._t) || 0));
  for (const [id, clean] of active.concat(ended.slice(0, 10))) {
    out.sessions[id] = clean;
  }
  let str;
  try {
    str = JSON.stringify(out);
    if (str.length > MAX_SNAPSHOT_CHARS) {
      // Trim ended sessions further, then reports, to stay comfortably inside D1 limits
      const endedIds = ended.map(([id]) => id).reverse();
      for (const id of endedIds) {
        if (str.length <= MAX_SNAPSHOT_CHARS) break;
        delete out.sessions[id];
        str = JSON.stringify(out);
      }
      while (str.length > MAX_SNAPSHOT_CHARS && out.reports.length > 5) {
        out.reports.pop();
        str = JSON.stringify(out);
      }
    }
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
  return J({
    ok: true,
    configured: Boolean(env && env.DB),
    emailReset: emailConfigured(env),
  });
}

export async function onRequestPost({ request, env }) {
  if (!env || !env.DB) {
    return J({ error: 'not_configured', message: 'Cloud backup database is not configured yet.' }, 503);
  }

  const ip = request.headers.get('cf-connecting-ip') || 'anon';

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
  const isAuthOp = op === 'signup' || op === 'login' || op === 'reset_request' || op === 'reset_confirm';
  const rateLimit = isAuthOp ? 30 : 120;
  if (!allowRate(`${ip}:${isAuthOp ? 'auth' : 'sync'}`, rateLimit, 60_000)) {
    return J({ error: 'rate_limited', message: 'Too many requests. Please wait a minute and try again.' }, 429);
  }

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

      const snap = compactSnapshot(body.snapshot);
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

    if (op === 'reset_request') {
      if (!emailConfigured(env)) {
        return J(
          {
            error: 'email_not_configured',
            message: 'Email reset codes are not turned on yet. Contact support on WhatsApp if you cannot access your account.',
          },
          503
        );
      }

      const email = String(body.email || '').trim().toLowerCase();
      if (!EMAIL_RE.test(email)) {
        return J({ error: 'bad_email', message: 'Please enter a valid email address.' }, 400);
      }

      if (!allowRate(`reset:${email}`, 5, 3_600_000)) {
        return J({ error: 'rate_limited', message: 'Too many reset codes requested. Please try again later.' }, 429);
      }

      const acct = await db.prepare('SELECT email, name FROM ctd_accounts WHERE email = ?').bind(email).first();
      // Always respond with ok:true for unknown emails so attackers cannot enumerate player accounts
      if (!acct) {
        return J({ ok: true, message: 'If an account exists for that email, we have sent a 6-digit code.' });
      }

      const now = Date.now();
      const prev = await db.prepare('SELECT created_at FROM ctd_reset_codes WHERE email = ?').bind(email).first();
      if (prev && now - prev.created_at < RESET_COOLDOWN_MS) {
        return J({ error: 'cooldown', message: 'Please wait a minute before asking for another code.' }, 429);
      }

      const code = randomSixDigitCode();
      const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
      const codeHash = await sha256Hex(`${salt}:${code}`);

      await db
        .prepare(
          'INSERT INTO ctd_reset_codes (email, code_salt, code_hash, attempts, created_at, expires_at) VALUES (?, ?, ?, 0, ?, ?) ON CONFLICT(email) DO UPDATE SET code_salt = excluded.code_salt, code_hash = excluded.code_hash, attempts = 0, created_at = excluded.created_at, expires_at = excluded.expires_at'
        )
        .bind(email, salt, codeHash, now, now + RESET_TTL_MS)
        .run();

      const sent = await sendResetEmail(env, acct.email, acct.name, code);
      if (!sent) {
        return J({ error: 'email_failed', message: 'Could not send the reset email right now. Please try again shortly.' }, 502);
      }

      return J({ ok: true, message: 'If an account exists for that email, we have sent a 6-digit code.' });
    }

    if (op === 'reset_confirm') {
      const email = String(body.email || '').trim().toLowerCase();
      const code = String(body.code || '').replace(/\s+/g, '');
      const password = String(body.password || '');

      if (!EMAIL_RE.test(email)) return J({ error: 'bad_email', message: 'Please enter a valid email address.' }, 400);
      if (!/^\d{6}$/.test(code)) return J({ error: 'bad_code', message: 'Enter the 6-digit code from your email.' }, 400);
      if (password.length < 8 || password.length > 200) {
        return J({ error: 'weak_password', message: 'Your new password needs at least 8 characters.' }, 400);
      }

      const now = Date.now();
      const rec = await db
        .prepare('SELECT email, code_salt, code_hash, attempts, expires_at FROM ctd_reset_codes WHERE email = ?')
        .bind(email)
        .first();

      if (!rec || rec.expires_at < now || rec.attempts >= RESET_MAX_ATTEMPTS) {
        if (rec) await db.prepare('DELETE FROM ctd_reset_codes WHERE email = ?').bind(email).run().catch(() => {});
        return J({ error: 'code_expired', message: 'That code expired or is no longer valid. Request a new code.' }, 400);
      }

      const actualHash = hexToBytes(await sha256Hex(`${rec.code_salt}:${code}`));
      const expectedHash = hexToBytes(rec.code_hash);
      if (!timingSafeEqual(actualHash, expectedHash)) {
        await db.prepare('UPDATE ctd_reset_codes SET attempts = attempts + 1 WHERE email = ?').bind(email).run().catch(() => {});
        return J({ error: 'bad_code', message: 'That 6-digit code is incorrect. Check your email and try again.' }, 400);
      }

      const acct = await db
        .prepare('SELECT email, name, snapshot FROM ctd_accounts WHERE email = ?')
        .bind(email)
        .first();
      if (!acct) {
        await db.prepare('DELETE FROM ctd_reset_codes WHERE email = ?').bind(email).run().catch(() => {});
        return J({ error: 'not_found', message: 'Account not found.' }, 404);
      }

      const newSalt = crypto.getRandomValues(new Uint8Array(16));
      const newHash = await hashPassword(password, newSalt, PBKDF2_ITERS);
      await db
        .prepare('UPDATE ctd_accounts SET pw_salt = ?, pw_hash = ?, pw_iters = ?, updated_at = ? WHERE email = ?')
        .bind(bytesToHex(newSalt), bytesToHex(newHash), PBKDF2_ITERS, now, email)
        .run();
      await db.prepare('DELETE FROM ctd_reset_codes WHERE email = ?').bind(email).run().catch(() => {});
      await db.prepare('DELETE FROM ctd_sessions WHERE email = ?').bind(email).run().catch(() => {});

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

      const snap = compactSnapshot(body.snapshot);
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
        if (sess) {
          await db.prepare('DELETE FROM ctd_sessions WHERE token_hash = ?').bind(tokenHash).run().catch(() => {});
        }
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
