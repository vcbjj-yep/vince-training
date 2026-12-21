// Vince's personal training + health pages. Separate from VCBJJ.
// Every request must carry a valid Cloudflare Access login (Cf-Access-Jwt-Assertion).
// Fails closed: if TEAM_DOMAIN / POLICY_AUD are not set, or the login is invalid, nothing is served.
// Pages: /vince-training-log  /kate-health-dashboard  /swt   API: /api/kv (live saving, D1)

const PAGES = {
  '/vince-training-log': '/vince-training-log.html',
  '/kate-health-dashboard': '/kate-health-dashboard.html',
  '/swt': '/swt.html',
  '/timer': '/timer.html',
  '/vince-health-dashboard': '/vince-health-dashboard.html',
};
let jwks = null, jwksAt = 0;

export default {
  async fetch(request, env) {
    if (!(await accessOk(request, env))) return text('Not available', 403);
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '').toLowerCase() || '/';
    if (path === '/api/kv') return kv(request, env);
    if (path === '/') return html('<!doctype html><meta name=viewport content="width=device-width"><title>Training</title><body style="font:18px sans-serif;padding:24px"><p><a href="/vince-training-log">Vince training log</a><p><a href="/kate-health-dashboard">Kate health dashboard</a><p><a href="/vince-health-dashboard">Vince health dashboard</a><p><a href="/swt">Soo Wah training</a><p><a href="/timer">Interval timer</a>');
    const asset = PAGES[path];
    if (!asset) return text('Not found', 404);
    const r = await env.ASSETS.fetch(new Request(new URL(asset, url).toString(), { method: 'GET' }));
    const h = new Headers(r.headers);
    h.set('Cache-Control', 'private, no-store');
    h.set('X-Robots-Tag', 'noindex, nofollow, noarchive');
    return new Response(r.body, { status: r.status, headers: h });
  },
};

function text(b, s) { return new Response(b, { status: s, headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' } }); }
function html(b) { return new Response(b, { headers: { 'Content-Type': 'text/html', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' } }); }
function json(o, s) { return new Response(JSON.stringify(o), { status: s || 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }); }

async function kv(request, env) {
  const db = env.TRAINING_DB, m = request.method;
  if (m === 'GET') {
    const rows = await db.prepare('SELECT k, v FROM kv').all();
    const out = {}; for (const r of rows.results) out[r.k] = r.v;
    return json(out);
  }
  if (m === 'PUT' || m === 'DELETE') {
    let b; try { b = await request.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
    const k = b && typeof b.k === 'string' ? b.k : '';
    if (!k || k.length > 200) return json({ error: 'bad key' }, 400);
    if (m === 'DELETE') { await db.prepare('DELETE FROM kv WHERE k = ?').bind(k).run(); return json({ ok: true }); }
    const v = typeof b.v === 'string' ? b.v : '';
    if (v.length > 500000) return json({ error: 'too large' }, 413);
    await db.prepare("INSERT INTO kv (k, v, updated_at) VALUES (?, ?, datetime('now')) ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at").bind(k, v).run();
    return json({ ok: true });
  }
  return text('Method not allowed', 405);
}

// --- Cloudflare Access JWT check -------------------------------------------
function b64u(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
async function accessOk(request, env) {
  try {
    if (!env.TEAM_DOMAIN || !env.POLICY_AUD) return false;
    const tok = request.headers.get('Cf-Access-Jwt-Assertion');
    if (!tok) return false;
    const [h, p, s] = tok.split('.');
    if (!h || !p || !s) return false;
    const head = JSON.parse(new TextDecoder().decode(b64u(h)));
    const pay = JSON.parse(new TextDecoder().decode(b64u(p)));
    const aud = Array.isArray(pay.aud) ? pay.aud : [pay.aud];
    if (aud.indexOf(env.POLICY_AUD) === -1) return false;
    if (pay.iss !== 'https://' + env.TEAM_DOMAIN) return false;
    if (!pay.exp || pay.exp * 1000 < Date.now()) return false;
    if (!jwks || Date.now() - jwksAt > 3600000) {
      const r = await fetch('https://' + env.TEAM_DOMAIN + '/cdn-cgi/access/certs');
      jwks = await r.json(); jwksAt = Date.now();
    }
    const jwk = jwks.keys.find(k => k.kid === head.kid);
    if (!jwk) return false;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    return await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64u(s), new TextEncoder().encode(h + '.' + p));
  } catch (e) { return false; }
}
