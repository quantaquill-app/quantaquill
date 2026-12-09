// 0.26 Quill MCP: read-only tools for AI assistants, over the MCP stdio transport.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import * as B from '../src/book.js';
import * as C from '../src/crypto.js';
import * as MS from '../src/messages.js';
import * as M from '../src/mcp.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', R = '0x2222222222222222222222222222222222222222';
const k1 = C.identity(new Uint8Array(32).fill(7));
// the fake chain, plus the account reads Quantum Security needs
const withAccounts = (net, nonce = 3) => async (url, opt) => {
  const { method, params } = JSON.parse(opt.body), ok = (result) => ({ ok: true, status: 200, json: async () => ({ result }) });
  if (method === 'eth_getCode' && params[0].toLowerCase() !== B.BOOK) return ok('0x'); // a plain wallet has no code
  if (method === 'eth_getTransactionCount') return ok('0x' + nonce.toString(16));
  if (method === 'eth_getTransactionByHash') return ok(null);
  return net.f(url, opt);
};
const call = async (s, name, args = {}, id = 1) => (await s.handle({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } })).result;

test('initialize, ping, tools/list: every tool is read-only', async () => {
  const s = M.server({ version: '9.9.9', f: chain().f });
  const init = await s.handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } } });
  assert.equal(init.result.protocolVersion, '2025-03-26', 'speaks the version the client asked for');
  assert.equal(init.result.serverInfo.version, '9.9.9'); assert.ok(init.result.capabilities.tools); assert.match(init.result.instructions, /read-only/);
  const odd = await s.handle({ jsonrpc: '2.0', id: 2, method: 'initialize', params: { protocolVersion: '1999-01-01' } });
  assert.equal(odd.result.protocolVersion, M.PROTOCOLS[0], 'an unknown version gets the newest one');
  assert.equal(await s.handle({ jsonrpc: '2.0', method: 'notifications/initialized' }), null, 'notifications get no answer');
  assert.deepEqual((await s.handle({ jsonrpc: '2.0', id: 3, method: 'ping' })).result, {});
  const { tools } = (await s.handle({ jsonrpc: '2.0', id: 4, method: 'tools/list' })).result;
  assert.equal(tools.length, 12);
  for (const t of tools) {
    assert.match(t.name, /^quill_[a-z]+$/); assert.equal(t.inputSchema.type, 'object');
    assert.equal(t.annotations.readOnlyHint, true); assert.equal(t.annotations.destructiveHint, false);
  }
  assert.equal((await s.handle({ jsonrpc: '2.0', id: 5, method: 'resources/list' })).error.code, -32601);
  assert.equal((await s.handle({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'quill_send' } })).error.code, -32602);
});

test('no write path: the MCP code cannot sign, send or open a key', () => {
  const src = fs.readFileSync(new URL('../src/mcp.js', import.meta.url), 'utf8').replace(/^\s*\/\/.*$/gm, '');
  for (const bad of ['prepare', 'B.send', 'eth_sendTransaction', 'unlockSeed', 'identity(', 'crypto.js', 'messages.js', 'KEYFILE', 'passphrase', 'sign(']) assert.ok(!src.includes(bad), `mcp.js must not contain ${bad}`);
});

test('quill_key, quill_history and quill_lookup read a published key', async () => {
  const net = chain(); await B.send(await MS.prepareKey(k1, o(net, A)));
  const s = M.server({ f: net.f });
  const k = await call(s, 'quill_key', { address: A.toUpperCase().replace('0X', '0x') });
  assert.equal(k.isError, false); assert.equal(k.structuredContent.current_key.id, k1.id); assert.equal(k.structuredContent.can_receive_messages, true);
  assert.equal(k.structuredContent.quantum_guard.on, false); assert.match(k.content[0].text, new RegExp(k1.id));
  assert.ok(!JSON.stringify(k.structuredContent).includes('"pk"'), 'no key bytes in the output');
  const h = await call(s, 'quill_history', { address: A });
  assert.equal(h.structuredContent.keys.length, 1); assert.equal(h.structuredContent.keys[0].link, 'first key');
  assert.match(h.structuredContent.keys[0].published.explorer, /robinhoodchain\.blockscout\.com\/tx\//);
  const l = await call(s, 'quill_lookup', { query: A });
  assert.equal(l.structuredContent.type, 'address'); assert.equal(l.structuredContent.key.id, k1.id);
  const none = await call(s, 'quill_key', { address: R });
  assert.equal(none.structuredContent.current_key, null); assert.match(none.content[0].text, /has not published/);
});

test('quill_security scores a wallet without the device checks', async () => {
  const net = chain(); await B.send(await MS.prepareKey(k1, o(net, A)));
  const r = await call(M.server({ f: withAccounts(net, 3) }), 'quill_security', { address: A });
  assert.equal(r.isError, false);
  const d = r.structuredContent; assert.equal(d.wallet_key, 'exposed'); assert.equal(d.transactions_sent, 3);
  assert.ok(d.checks.every((c) => c.group !== 'device'), 'device checks are left out');
  assert.ok(d.score >= 0 && d.score <= 100); assert.ok(d.checks.find((c) => c.check === 'Key published from this wallet').state === 'ok');
});

test('bad input comes back as a tool error, not a crash', async () => {
  const s = M.server({ f: withAccounts(chain()) });
  const a = await call(s, 'quill_key', { address: 'hello' }); assert.equal(a.isError, true); assert.match(a.content[0].text, /full 0x address/);
  const b = await call(s, 'quill_cosigners', { sha256: 'xyz' }); assert.equal(b.isError, true); assert.match(b.content[0].text, /SHA-256/);
  const c = await call(s, 'quill_notary', { sha256: 'ab'.repeat(32), tx: '0x' + '12'.repeat(32) }); assert.equal(c.isError, true); assert.match(c.content[0].text, /not found/);
});

test('quill mcp over stdio: JSON lines only on stdout, no key file opened', async () => {
  const p = spawn(process.execPath, [new URL('../cli/quill.mjs', import.meta.url).pathname, 'mcp'], { env: { ...process.env, QUILL_KEY: '/nonexistent/key.json', QUILL_PASSPHRASE: '' } });
  let out = '', err = '';
  p.stdout.on('data', (d) => (out += d)); p.stderr.on('data', (d) => (err += d));
  p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } }) + '\n');
  p.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
  p.stdin.write('not json\n');
  p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) + '\n');
  await new Promise((r) => { const t = setInterval(() => { if (out.split('\n').filter(Boolean).length >= 3) { clearInterval(t); r(); } }, 20); });
  p.stdin.end(); await new Promise((r) => p.on('exit', r));
  const lines = out.split('\n').filter(Boolean).map((l) => JSON.parse(l));
  assert.equal(lines.length, 3);
  assert.equal(lines.find((m) => m.id === 1).result.serverInfo.name, 'quantaquill');
  assert.equal(lines.find((m) => m.error).error.code, -32700);
  assert.equal(lines.find((m) => m.id === 2).result.tools.length, 12);
  assert.match(err, /read-only/); assert.ok(!/No key at/.test(err), 'the key file was never looked for');
});
