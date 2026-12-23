// Close the Deal event log: stores funnel events in your Cloudflare D1 database (free, no monthly cap).
// POST /api/e  { event, at, site, reason, ... }  -> saved. Needs the D1 binding named DB.
// GET  /api/e?token=ADMIN_TOKEN[&days=30]  -> CSV for the funnel dashboard. Needs an ADMIN_TOKEN environment variable.
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const FIELDS = ['at', 'event', 'name', 'email', 'born_in', 'personality', 'dream', 'goal', 'character', 'difficulty', 'profit', 'orders', 'top_leak', 'site', 'reason', 'country'];
const SQL = 'CREATE TABLE IF NOT EXISTS ctd_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, ' + FIELDS.map((f) => f + ' TEXT').join(', ') + ')';
let ready = false;
async function init(db) { if (ready) return; await db.prepare(SQL).run(); await db.prepare('CREATE INDEX IF NOT EXISTS idx_ctd_events_ts ON ctd_events(ts)').run(); ready = true; }
const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
const q = (v) => { v = v == null ? '' : String(v); if (/^[=+\-@]/.test(v)) v = "'" + v; return /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };

export async function onRequestPost({ request, env }) {
  if (!env.DB) return J({ error: 'not_configured' }, 503);
  let b; try { const t = await request.text(); if (t.length > 4000) return J({ error: 'too_big' }, 413); b = t.trim().startsWith('{') ? JSON.parse(t) : Object.fromEntries(new URLSearchParams(t)); } catch { return J({ error: 'bad_request' }, 400); }
  const ev = String(b.event || '').slice(0, 40);
  if (!/^[a-z0-9_]+$/i.test(ev)) return J({ error: 'bad_event' }, 400);
  const row = { ...b, event: ev, country: b.country || request.headers.get('cf-ipcountry') || '' };
  const vals = FIELDS.map((f) => (row[f] == null ? '' : String(row[f]).slice(0, 200)));
  try {
    await init(env.DB);
    await env.DB.prepare('INSERT INTO ctd_events (ts, ' + FIELDS.join(',') + ') VALUES (?,' + FIELDS.map(() => '?').join(',') + ')').bind(Date.now(), ...vals).run();
    return J({ ok: true });
  } catch (e) { return J({ error: 'server' }, 500); }
}

export async function onRequestGet({ request, env }) {
  if (!env.DB || !env.ADMIN_TOKEN) return J({ error: 'not_configured' }, 503);
  const u = new URL(request.url), tok = u.searchParams.get('token') || '';
  if (!same(tok, String(env.ADMIN_TOKEN))) return J({ error: 'forbidden' }, 403);
  const days = Math.min(Math.max(+u.searchParams.get('days') || 90, 1), 365);
  try {
    await init(env.DB);
    const r = await env.DB.prepare('SELECT ' + FIELDS.join(',') + ' FROM ctd_events WHERE ts > ? ORDER BY ts DESC LIMIT 20000').bind(Date.now() - days * 864e5).all();
    const out = [FIELDS.join(',')].concat((r.results || []).map((x) => FIELDS.map((f) => q(x[f])).join(',')));
    return new Response(out.join('\n'), { headers: { 'content-type': 'text/csv; charset=utf-8', 'cache-control': 'no-store' } });
  } catch (e) { return J({ error: 'server' }, 500); }
}
export const onRequest = () => J({ error: 'method' }, 405);
