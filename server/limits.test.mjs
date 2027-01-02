import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import worker, { address } from './src/index.js';

/* the part of D1 that the server uses, over SQLite in memory */
const sql = new DatabaseSync(':memory:');
const stmt = (q, v = []) => ({
  bind: (...a) => stmt(q, a),
  all: async () => ({ results: sql.prepare(q).all(...v) }),
  first: async () => sql.prepare(q).get(...v) || null,
  run: async () => sql.prepare(q).run(...v)
});
const DB = { prepare: (q) => stmt(q), batch: (list) => Promise.all(list.map((s) => s.all())) };
const SITE = 'https://site.example', env = { DB, SITE, ADMIN_KEY: 'a-long-test-password' }, AT = 'https://limits.example';
const ask = (ip, domain = 'example.com', origin = SITE) => worker.fetch(new Request(AT + '/check', { method: 'POST', body: JSON.stringify({ domain }), headers: { origin, 'cf-connecting-ip': ip } }), env);
const form = (path, data, cookie = '', origin = AT, ip = '9.9.9.9') => worker.fetch(new Request(AT + path, { method: 'POST', body: new URLSearchParams(data), headers: { origin, cookie, 'cf-connecting-ip': ip } }), env);
const enter = async () => (await form('/admin/login', { key: env.ADMIN_KEY }, '', AT, '7.7.7.7')).headers.get('set-cookie').split(';')[0];

test('an IPv6 home counts as one address', () => {
  assert.equal(address('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
  assert.equal(address('2001:db8::1'), '2001:db8:0:0::/64');
  assert.equal(address('1.2.3.4'), '1.2.3.4');
});
test('only the site may ask, and only about a domain', async () => {
  assert.equal((await ask('1.1.1.1', 'example.com', 'https://other.example')).status, 403);
  assert.equal((await ask('1.1.1.1', '=cmd|x')).status, 400);
  assert.equal((await ask('1.1.1.1', '<b>.com')).status, 400);
});
test('a burst is refused, then the address is blocked', async () => {
  for (let i = 0; i < 8; i++) assert.equal((await ask('2.2.2.2')).status, 200);
  assert.deepEqual(await (await ask('2.2.2.2')).json(), { ok: false, why: 'fast' });
  for (let i = 0; i < 49; i++) await ask('2.2.2.2');
  assert.equal((await (await ask('2.2.2.2')).json()).why, 'blocked');
  assert.equal((await ask('3.3.3.3')).status, 200);
});
test('the daily limit holds after the burst has passed', async () => {
  for (let i = 0; i < 30; i++) sql.prepare('INSERT INTO checks VALUES (?, ?, ?, ?, 1)').run(Date.now() - 36e5, '4.4.4.4', 'KW', 'example.com');
  assert.equal((await (await ask('4.4.4.4')).json()).why, 'day');
});
test('the log needs the password', async () => {
  for (const p of ['/admin', '/admin/log.csv', '/admin?ip=2.2.2.2']) assert.doesNotMatch(await (await worker.fetch(new Request(AT + p), env)).text(), /2\.2\.2\.2/);
  const forged = `s=${Date.now() + 1e9}.${'0'.repeat(64)}`;
  assert.doesNotMatch(await (await worker.fetch(new Request(AT + '/admin', { headers: { cookie: forged } }), env)).text(), /2\.2\.2\.2/);
  const cookie = await enter(), seen = await (await worker.fetch(new Request(AT + '/admin', { headers: { cookie } }), env)).text();
  assert.match(seen, /2\.2\.2\.2/);
  assert.match(await (await worker.fetch(new Request(AT + '/admin/log.csv', { headers: { cookie } }), env)).text(), /2\.2\.2\.2,,example\.com,1/);
});
test('the owner can unblock and block, but another site cannot do it for them', async () => {
  const cookie = await enter();
  assert.equal((await form('/admin/unblock', { ip: '2.2.2.2' }, cookie, 'https://other.example')).status, 403);
  await form('/admin/unblock', { ip: '2.2.2.2' }, cookie);
  assert.notEqual((await (await ask('2.2.2.2')).json()).why, 'blocked');
  await form('/admin/block', { ip: '3.3.3.3' }, cookie);
  assert.equal((await (await ask('3.3.3.3')).json()).why, 'blocked');
});
test('guessing the password is stopped', async () => {
  for (let i = 0; i < 5; i++) assert.equal((await form('/admin/login', { key: 'wrong' })).status, 401);
  assert.equal((await form('/admin/login', { key: env.ADMIN_KEY })).status, 429);
});
test('a short password opens nothing', async () => {
  assert.equal((await worker.fetch(new Request(AT + '/admin'), { ...env, ADMIN_KEY: 'short' })).status, 503);
});
test('addresses are deleted after 30 days', async () => {
  sql.prepare('INSERT INTO checks VALUES (?, ?, ?, ?, 1)').run(Date.now() - 31 * 864e5, '5.5.5.5', '', 'example.com');
  await worker.scheduled({}, env);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM checks WHERE ip = '5.5.5.5'").get().n, 0);
});
