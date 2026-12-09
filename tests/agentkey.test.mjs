// 0.28 Agent Key: a separate key the owner's key signs over for the agent, with expiry and revoke.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import * as G from '../src/agent.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', E = '0x4444444444444444444444444444444444444444';
const k1 = C.identity(new Uint8Array(32).fill(7)), eve = C.identity(new Uint8Array(32).fill(3));
const ak1 = G.newAgentKey(new Uint8Array(32).fill(21)), ak2 = G.newAgentKey(new Uint8Array(32).fill(22));
const now = () => Math.floor(Date.now() / 1000);
const net0 = (ago = 0) => chain({ t0: now() - B.START - 10 - ago }); // block times close to the real clock
const put = async (net, from, box) => B.send(await B.prepare(B.callSend(G.REGISTRY, box), { ...o(net, from), from }));
const rc = (ak, t, extra = {}) => G.signReceipt(ak, { agent: A, question: 'q?', answer: 'an answer', sources: ['https://quantaquill.com'], t, ...extra });

test('agent key: records, ids and key files', async () => {
  const exp = now() + 86400;
  const box = G.agentKeyPayload(k1, A, ak1, exp);
  assert.equal(box.length, 9 + 1952 + 32 + 2 * 3309);
  assert.equal(B.boxKind(box), 'agent');
  const r = G.readAgent(box);
  assert.equal(r.kind, 'key'); assert.equal(r.expires, exp); assert.equal(G.agentKeyId(r.sigPk, r.hashPk), ak1.id);
  assert.match(ak1.id, /^A-[0-9A-F]{4}(-[0-9A-F]{4}){3}$/);
  assert.equal(G.readAgent(box.slice(0, -1)), null);
  const u = G.readAgent(G.agentRevokePayload(k1, A, G.akHash(ak1.sigPk, ak1.hashPk), exp - 10));
  assert.equal(u.kind, 'unkey'); assert.equal(u.from, exp - 10);
  assert.throws(() => G.agentKeyPayload(k1, A, ak1, -1), /expiry/);
  // key files: plain and locked
  const plain = await G.agentKeyFile(ak1, A, exp);
  assert.equal(JSON.parse(plain).v, 'quill-agent-key/1');
  assert.equal((await G.loadAgentKey(plain)).id, ak1.id);
  const locked = await G.agentKeyFile(ak1, A, exp, 'correct horse');
  assert.equal(JSON.parse(locked).seed, undefined);
  await assert.rejects(G.loadAgentKey(locked), /locked/);
  await assert.rejects(G.loadAgentKey(locked, 'wrong'), /Wrong passphrase/);
  const l = await G.loadAgentKey(locked, 'correct horse');
  assert.equal(l.id, ak1.id); assert.equal(l.owner, A);
  const bad = JSON.parse(plain); bad.id = ak2.id;
  await assert.rejects(G.loadAgentKey(JSON.stringify(bad)), /damaged/);
  assert.throws(() => G.readAgentKeyFile('{"v":"x"}'), /not a Quantaquill agent key/);
});

test('agent key: issue, sign receipts, expiry window', async () => {
  const net = net0();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await assert.rejects(G.prepareAgentKey(k1, { days: 0 }, o(net, A)), /1 to 365/);
  await assert.rejects(G.prepareAgentKey(eve, {}, o(net, A)), /different key/);
  const p = await G.prepareAgentKey(k1, { days: 30, agentKey: ak1 }, o(net, A));
  assert.equal(p.tx.value, '0x0'); assert.equal(p.agentKey.id, ak1.id);
  await B.send(p);
  const ks = await G.agentKeysOf(A, net.f);
  assert.equal(ks.length, 1); assert.equal(ks[0].id, ak1.id); assert.equal(ks[0].status, 'active'); assert.equal(ks[0].signedBy, k1.id);
  assert.ok(Math.abs(ks[0].expires - (p.expires * 1000)) < 1);
  assert.equal(await G.agentOf(A, net.f), null, 'an agent key alone is not a profile');
  const t = ks[0].since.time + 5000;
  let c = await G.checkReceipt(rc(ak1, t, { hash: true }), net.f);
  assert.equal(c.ok, true); assert.equal(c.status, 'agent key'); assert.equal(c.slhOk, true); assert.equal(c.keyId, ak1.id);
  assert.match(G.why(c), /agent key A-/);
  // an edit fails; a time before the key, or after it expired, fails
  const ed = rc(ak1, t); ed.answer = 'another answer';
  assert.equal((await G.checkReceipt(ed, net.f)).ok, false);
  c = await G.checkReceipt(rc(ak1, ks[0].since.time - 1000), net.f); assert.equal(c.status, 'before'); assert.equal(c.ok, false);
  c = await G.checkReceipt(rc(ak1, ks[0].expires + 1000), net.f); assert.equal(c.status, 'agent key expired'); assert.equal(c.ok, false);
  assert.match(G.why(c), /expired/);
  // a key this address never issued
  c = await G.checkReceipt(rc(ak2, t), net.f); assert.equal(c.dsaOk, false); assert.equal(c.ok, false);
  // the receipt names the owner address; the same receipt under another address fails
  const other = rc(ak1, t); other.agent = E;
  assert.equal((await G.checkReceipt(other, net.f)).ok, false);
});

test('agent key: forged and copied records do not count', async () => {
  const net = net0();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await MS.prepareKey(eve, o(net, E)));
  const exp = now() + 86400;
  // no proof of possession: the last signature is by another key
  const box = G.agentKeyPayload(k1, A, ak1, exp); const fake = G.agentKeyPayload(k1, A, { ...ak1, sigSk: ak2.sigSk }, exp);
  await put(net, A, fake);
  // signed by eve's key but sent from A; and A's record copied and sent from E
  await put(net, A, G.agentKeyPayload(eve, A, ak2, exp));
  await put(net, E, box);
  // longer than 366 days
  await put(net, A, G.agentKeyPayload(k1, A, ak2, now() + 400 * 86400));
  assert.deepEqual(await G.agentKeysOf(A, net.f), []);
  assert.deepEqual(await G.agentKeysOf(E, net.f), []);
  await put(net, A, box); await put(net, A, G.agentKeyPayload(k1, A, ak1, exp + 999));
  const ks = await G.agentKeysOf(A, net.f);
  assert.equal(ks.length, 1, 'only the first record of a key counts'); assert.equal(ks[0].expires, exp * 1000);
  // eve cannot revoke A's agent key
  await put(net, E, G.agentRevokePayload(eve, E, ks[0].hash, now()));
  await put(net, A, G.agentRevokePayload(eve, A, ks[0].hash, now()));
  assert.equal((await G.agentKeysOf(A, net.f))[0].revoked, null);
});

test('agent key: revoke from a time, and the owner key revoked', async () => {
  const net = net0(3600); // an hour ago, so a revoke's time has passed
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await G.prepareAgentKey(k1, { days: 30, agentKey: ak1 }, o(net, A)));
  let k = (await G.agentKeysOf(A, net.f))[0];
  const from = Math.floor(k.since.time / 1000) + 1; // the next block: receipts from then on stop counting
  const t1 = k.since.time + 500, t2 = k.since.time + 60000;
  await assert.rejects(G.prepareAgentKeyRevoke(k1, 'A-0000', {}, o(net, A)), /no agent key/);
  await B.send(await G.prepareAgentKeyRevoke(k1, ak1.id, { from }, o(net, A)));
  k = (await G.agentKeysOf(A, net.f))[0];
  assert.equal(k.status, 'revoked'); assert.equal(k.end, from * 1000);
  await assert.rejects(G.prepareAgentKeyRevoke(k1, ak1.id, {}, o(net, A)), /already revoked/);
  assert.equal((await G.checkReceipt(rc(ak1, t1), net.f)).ok, true, 'signed before the revoke time');
  const c = await G.checkReceipt(rc(ak1, t2), net.f);
  assert.equal(c.ok, false); assert.equal(c.status, 'agent key revoked'); assert.match(G.why(c), /revoked/);
  // a revoke can never reach past its own block
  await B.send(await G.prepareAgentKey(k1, { days: 30, agentKey: ak2 }, o(net, A)));
  await B.send(await G.prepareAgentKeyRevoke(k1, ak2.id, { from: now() + 10 * 86400 }, o(net, A)));
  k = (await G.agentKeysOf(A, net.f)).find((x) => x.id === ak2.id);
  assert.equal(k.end, k.revoked.time);
  // revoking the owner key that issued an agent key ends it too
  const net2 = net0(3600);
  await B.send(await MS.prepareKey(k1, o(net2, A)));
  await B.send(await G.prepareAgentKey(k1, { days: 30, agentKey: ak1 }, o(net2, A)));
  await B.send(await MS.prepareRevoke([], o(net2, A)));
  k = (await G.agentKeysOf(A, net2.f))[0];
  assert.equal(k.status, 'owner key revoked');
  assert.equal((await G.checkReceipt(rc(ak1, k.since.time + 500), net2.f)).ok, true);
  assert.equal((await G.checkReceipt(rc(ak1, k.end + 1000), net2.f)).status, 'owner key revoked');
});

test('agent key: MCP lists agent keys and checks receipts signed with one', async () => {
  const { server } = await import('../src/mcp.js');
  const net = net0();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await G.prepareAgentKey(k1, { days: 30, agentKey: ak1 }, o(net, A)));
  const s = server({ version: 't', f: net.f });
  const call = async (name, args) => (await s.handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } })).result;
  let r = await call('quill_agent', { address: A });
  assert.equal(r.structuredContent.agent, null);
  assert.equal(r.structuredContent.agent_keys[0].id, ak1.id); assert.equal(r.structuredContent.agent_keys[0].status, 'active');
  assert.match(r.content[0].text, /Agent keys: A-/);
  const k = (await G.agentKeysOf(A, net.f))[0];
  r = await call('quill_receipt', { receipt: JSON.stringify(rc(ak1, k.since.time + 1000)) });
  assert.equal(r.structuredContent.valid, true); assert.equal(r.structuredContent.key, 'agent key'); assert.equal(r.structuredContent.agent_key.issued_by, k1.id);
});
