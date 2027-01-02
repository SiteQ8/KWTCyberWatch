/* Counts the checks of the exposure page for each address, stops heavy use, and keeps a log that only the owner can read. */

const HOUR = 36e5, DAY = 24 * HOUR;
const KEEP = 30 * DAY;      // how long an address is kept
const PER_DAY = 30;         // many phones share one address, so this is above the page's own limit of ten
const BURST = 8;            // checks in five minutes
const REFUSED = 50;         // refusals in a day before the address is blocked
const BLOCK = 7 * DAY;
const TRIES = 5;            // wrong passwords in an hour

const SCHEMA = [
  'CREATE TABLE IF NOT EXISTS checks (at INTEGER NOT NULL, ip TEXT NOT NULL, country TEXT, domain TEXT, ok INTEGER NOT NULL)',
  'CREATE INDEX IF NOT EXISTS checks_ip ON checks (ip, at)',
  'CREATE INDEX IF NOT EXISTS checks_at ON checks (at)',
  'CREATE TABLE IF NOT EXISTS blocks (ip TEXT PRIMARY KEY, until INTEGER NOT NULL, why TEXT)',
  'CREATE TABLE IF NOT EXISTS tries (at INTEGER NOT NULL, ip TEXT NOT NULL)'
];
let made = null;
const tables = (db) => (made = made || db.batch(SCHEMA.map((q) => db.prepare(q))).catch((e) => { made = null; throw e; }));

/* one home has a whole /64 of IPv6, so that is what counts as one address */
export function address(ip) {
  if (!ip || !ip.includes(':') || ip.includes('.')) return ip || 'unknown';
  const [a, b] = ip.toLowerCase().split('::'), left = a ? a.split(':') : [], right = b ? b.split(':') : [];
  const all = b === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  return all.slice(0, 4).map((x) => x.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

const json = (body, status, origin) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'access-control-allow-origin': origin, vary: 'origin' } });

async function check(req, env, now) {
  const origin = req.headers.get('origin');
  if (origin !== env.SITE) return new Response('Not allowed', { status: 403 });
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': origin, 'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '86400' } });
  if (req.method !== 'POST') return json({ ok: false }, 405, origin);
  let domain = '';
  try { domain = String(JSON.parse((await req.text()).slice(0, 400)).domain).toLowerCase(); } catch (e) { /* refused below */ }
  if (domain.length > 253 || !/^([a-z0-9_-]+\.)+[a-z][a-z0-9-]+$/.test(domain)) return json({ ok: false, why: 'domain' }, 400, origin);

  const db = env.DB, ip = address(req.headers.get('cf-connecting-ip')), country = (req.cf && req.cf.country) || '';
  const [b, c] = await db.batch([
    db.prepare('SELECT until FROM blocks WHERE ip = ? AND until > ?').bind(ip, now),
    db.prepare('SELECT COALESCE(SUM(ok), 0) AS good, COALESCE(SUM(1 - ok), 0) AS refused, COALESCE(SUM(ok AND at > ?), 0) AS burst FROM checks WHERE ip = ? AND at > ?').bind(now - 3e5, ip, now - DAY)
  ]);
  if (b.results.length) return json({ ok: false, why: 'blocked' }, 429, origin);   // not logged again, so a flood fills nothing
  const n = c.results[0], why = n.good >= PER_DAY ? 'day' : n.burst >= BURST ? 'fast' : '';
  const todo = [db.prepare('INSERT INTO checks (at, ip, country, domain, ok) VALUES (?, ?, ?, ?, ?)').bind(now, ip, country, domain, why ? 0 : 1)];
  if (why && n.refused + 1 >= REFUSED) todo.push(db.prepare('INSERT OR REPLACE INTO blocks (ip, until, why) VALUES (?, ?, ?)').bind(ip, now + BLOCK, 'auto'));
  await db.batch(todo);
  return why ? json({ ok: false, why }, 429, origin) : json({ ok: true }, 200, origin);
}

/* ---- the owner's page ---- */
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
async function sign(key, text) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(text)));
}
/* both sides are digests of one length, compared without stopping at the first difference */
const same = (a, b) => { let d = a.length ^ b.length; for (let i = 0; i < a.length && i < b.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
async function entered(req, env, now) {
  const m = /(?:^|;\s*)s=(\d+)\.([0-9a-f]{64})/.exec(req.headers.get('cookie') || '');
  return !!m && +m[1] > now && same(m[2], await sign(env.ADMIN_KEY, 'session ' + m[1]));
}
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');
const SAFE = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin', 'x-robots-tag': 'noindex', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" };
const page = (body, status) => new Response(`<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>سجل الزوار</title><style>
body{margin:0;background:#071527;color:#eef2f7;font:17px/1.8 system-ui,sans-serif}main{max-width:820px;margin:auto;padding:24px 18px 60px}h1{font-size:28px;margin:0 0 6px}p{color:#b3c0d0;margin:0 0 16px}a{color:#38c6f4}bdi{font-family:ui-monospace,monospace;overflow-wrap:anywhere}
.t{font-family:inherit;white-space:nowrap}article{border-top:1px solid #28405f;padding:14px 0}article p{margin:0}form{display:inline}button,input{min-height:46px;font:inherit;padding:4px 18px;border:1px solid #5a6f8a;background:#0b1f3a;color:inherit}button{cursor:pointer}input{width:100%;box-sizing:border-box;margin:6px 0 12px;direction:ltr}.b{color:#f07a4a;font-weight:600}
</style></head><body><main>${body}</main></body></html>`, { status: status || 200, headers: { ...SAFE, 'content-type': 'text/html; charset=utf-8' } });
const go = (to, cookie) => new Response(null, { status: 303, headers: { ...SAFE, location: to, ...(cookie ? { 'set-cookie': cookie } : {}) } });
const when = (t) => new Date(t).toLocaleString('en-GB', { timeZone: 'Asia/Kuwait', dateStyle: 'medium', timeStyle: 'short' });
const login = (say, status) => page(`<h1>سجل الزوار</h1><p>${say || 'هذي الصفحة لصاحب الموقع بس.'}</p><form method="post" action="/admin/login"><label for="key">كلمة السر</label><input id="key" name="key" type="password" autocomplete="current-password" required><button>دخول</button></form>`, status);

async function admin(req, env, url, now) {
  const db = env.DB, ip = address(req.headers.get('cf-connecting-ip')), post = req.method === 'POST';
  if (!env.ADMIN_KEY || env.ADMIN_KEY.length < 16) return page('<h1>سجل الزوار</h1><p>كلمة السر مو مضبوطة. حط ADMIN_KEY من 16 حرف أو أكثر في إعدادات Cloudflare.</p>', 503);
  if (post && req.headers.get('origin') !== url.origin) return new Response('Not allowed', { status: 403 });
  if (post && url.pathname === '/admin/login') {
    const t = await db.prepare('SELECT COUNT(*) AS n FROM tries WHERE ip = ? AND at > ?').bind(ip, now - HOUR).first();
    if (t.n >= TRIES) return login('محاولات وايد. جرب بعد ساعة.', 429);
    const key = String((await req.formData()).get('key') || '');
    if (!same(await sign(env.ADMIN_KEY, 'login'), await sign(key || ' ', 'login'))) {
      await db.prepare('INSERT INTO tries (at, ip) VALUES (?, ?)').bind(now, ip).run();
      return login('كلمة السر غلط.', 401);
    }
    const until = now + 12 * HOUR;
    return go('/admin', `s=${until}.${await sign(env.ADMIN_KEY, 'session ' + until)}; Path=/admin; Max-Age=43200; HttpOnly; Secure; SameSite=Strict`);
  }
  if (!(await entered(req, env, now))) return login('', url.pathname === '/admin' ? 200 : 401);
  if (post) {
    const f = await req.formData(), who = String(f.get('ip') || '').slice(0, 60);
    if (url.pathname === '/admin/block' && who) await db.prepare('INSERT OR REPLACE INTO blocks (ip, until, why) VALUES (?, ?, ?)').bind(who, now + 365 * DAY, 'owner').run();
    else if (url.pathname === '/admin/unblock' && who) await db.prepare('DELETE FROM blocks WHERE ip = ?').bind(who).run();
    else if (url.pathname === '/admin/logout') return go('/admin', 's=; Path=/admin; Max-Age=0; HttpOnly; Secure; SameSite=Strict');
    return go('/admin');
  }
  const button = (path, text, who) => `<form method="post" action="/admin/${path}">${who ? `<input type="hidden" name="ip" value="${esc(who)}">` : ''}<button>${text}</button></form>`;
  if (url.pathname === '/admin/log.csv') {
    const r = await db.prepare('SELECT at, ip, country, domain, ok FROM checks WHERE at > ? ORDER BY at DESC LIMIT 20000').bind(now - KEEP).all();
    return new Response('time_utc,ip,country,domain,allowed\n' + r.results.map((x) => [new Date(x.at).toISOString(), x.ip, x.country, x.domain, x.ok].join(',')).join('\n') + '\n', { headers: { ...SAFE, 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="visitors.csv"' } });
  }
  const one = url.searchParams.get('ip');
  if (one) {
    const r = await db.prepare('SELECT at, country, domain, ok FROM checks WHERE ip = ? AND at > ? ORDER BY at DESC LIMIT 200').bind(one, now - KEEP).all();
    return page(`<h1><bdi>${esc(one)}</bdi></h1><p><a href="/admin">رجوع</a></p>${r.results.map((x) => `<article><p><bdi>${esc(x.domain)}</bdi></p><p><bdi class="t">${esc(when(x.at))}</bdi>${x.ok ? '' : '، <span class="b">مرفوض</span>'}</p></article>`).join('') || '<p>ما في شي.</p>'}`);
  }
  const [s, b] = await db.batch([
    db.prepare('SELECT ip, MAX(country) AS country, SUM(ok) AS good, SUM(1 - ok) AS refused, COUNT(DISTINCT domain) AS names, MAX(at) AS last FROM checks WHERE at > ? GROUP BY ip ORDER BY refused DESC, good DESC LIMIT 200').bind(now - KEEP),
    db.prepare('SELECT ip, until, why FROM blocks WHERE until > ? ORDER BY until DESC LIMIT 200').bind(now)
  ]);
  const stopped = new Set(b.results.map((x) => x.ip));
  return page(`<h1>سجل الزوار</h1><p>آخر 30 يوم، والأكثر رفضا أول. <a href="/admin/log.csv">نزل السجل كامل</a></p>${button('logout', 'خروج')}
${b.results.length ? `<h2>الموقوفين</h2>${b.results.map((x) => `<article><p><bdi>${esc(x.ip)}</bdi></p><p>لغاية <bdi class="t">${esc(when(x.until))}</bdi>، ${x.why === 'auto' ? 'توقف تلقائيا' : 'وقفته إنت'}</p>${button('unblock', 'فك الإيقاف', x.ip)}</article>`).join('')}` : ''}
<h2>العناوين</h2>${s.results.map((x) => `<article><p><a href="/admin?ip=${encodeURIComponent(x.ip)}"><bdi>${esc(x.ip)}</bdi></a> ${esc(x.country)}</p><p>فحوص: ${x.good}، مرفوضة: ${x.refused}، نطاقات: ${x.names}، آخر مرة: <bdi class="t">${esc(when(x.last))}</bdi></p>${stopped.has(x.ip) ? '<p class="b">موقوف</p>' : button('block', 'وقفه', x.ip)}</article>`).join('') || '<p>للحين ما في زوار.</p>'}`);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), now = Date.now();
    try {
      if (url.pathname === '/check') { await tables(env.DB); return await check(req, env, now); }
      if (url.pathname === '/admin' || url.pathname.startsWith('/admin/')) { await tables(env.DB); return await admin(req, env, url, now); }
      return new Response('Not found', { status: 404 });
    } catch (e) {
      console.error(e);
      return new Response('Error', { status: 500, headers: url.pathname === '/check' ? { 'access-control-allow-origin': env.SITE } : {} });
    }
  },
  async scheduled(event, env) {
    const now = Date.now();
    await tables(env.DB);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM checks WHERE at < ?').bind(now - KEEP),
      env.DB.prepare('DELETE FROM tries WHERE at < ?').bind(now - DAY),
      env.DB.prepare('DELETE FROM blocks WHERE until < ?').bind(now)
    ]);
  }
};
