// 0.27 Quantum Agent: agent registry records and signed answer receipts, checked against key history (0.15).
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import * as G from '../src/agent.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', R = '0x2222222222222222222222222222222222222222';
const k1 = C.identity(new Uint8Array(32).fill(7)), k2 = C.identity(new Uint8Array(32).fill(8)), eve = C.identity(new Uint8Array(32).fill(3));
const P = { name: 'Quill Agent', url: 'https://offrouter.org/agents/0xed6f835b94cd9890aad0fe9cc77a8942', about: 'Answers questions about QuillBook. Read-only.' };
const keyTime = async (net, a) => (await B.keyOf(a, net.f)).time;

test('agent: registry address and profile checks', () => {
  assert.equal(G.REGISTRY, '0x' + Buffer.from((await_k())).toString('hex').slice(-40));
  assert.throws(() => G.normProfile({ name: '  ' }), /name/);
  assert.throws(() => G.normProfile({ name: 'x'.repeat(61) }), /up to 60/);
  assert.throws(() => G.normProfile({ name: 'A', url: 'http://x.org' }), /https:\/\//);
  assert.throws(() => G.normProfile({ name: 'A', about: 'y'.repeat(281) }), /up to 280/);
  assert.deepEqual(G.normProfile({ name: '  Quill \n  Agent ', url: '', about: 'a‮b' }), { v: 1, name: 'Quill Agent', url: '', about: 'ab' });
  const box = G.profilePayload(k1, A, P);
  assert.equal(B.boxKind(box), 'agent');
  assert.deepEqual(G.readAgent(box).profile, { v: 1, ...P });
  assert.equal(G.readAgent(box.slice(0, -1)), null);
  assert.equal(G.readAgent(G.retirePayload(k1, A)).kind, 'retire');
});
import { keccak_256 } from '@noble/hashes/sha3.js';
function await_k() { return keccak_256(new TextEncoder().encode('quantaquill.agent/v1')); }

test('agent: register, update, list, retire', async () => {
  const net = chain();
  await assert.rejects(G.prepareAgent(k1, P, o(net, A)), /no Quantaquill key/);
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await MS.prepareKey(k2, o(net, R)));
  await assert.rejects(G.prepareAgent(k2, P, o(net, A)), /different key/);
  const p = await G.prepareAgent(k1, P, o(net, A));
  assert.equal(p.tx.to, B.BOOK); assert.equal(p.tx.value, '0x0');
  await B.send(p);
  let a = await G.agentOf(A, net.f);
  assert.equal(a.profile.name, 'Quill Agent'); assert.equal(a.signedBy, k1.id); assert.equal(a.retired, null);
  assert.equal(a.key.id, k1.id);
  await B.send(await G.prepareAgent(k1, { ...P, about: 'Now with receipts.' }, o(net, A)));
  await B.send(await G.prepareAgent(k2, { name: 'Other' }, o(net, R)));
  a = await G.agentOf(A, net.f);
  assert.equal(a.profile.about, 'Now with receipts.'); assert.equal(a.records, 2); assert.ok(a.since.block < a.updated.block);
  const all = await G.agents(net.f);
  assert.deepEqual(all.map((x) => x.owner), [R, A]);
  assert.equal(await G.agentOf('0x3333333333333333333333333333333333333333', net.f), null);
  // a registry record is not a message
  assert.equal((await B.byAddress(A, net.f)).sent, 0);
  await B.send(await G.prepareRetire(k1, o(net, A)));
  a = await G.agentOf(A, net.f); assert.ok(a.retired);
  await assert.rejects(G.prepareRetire(k1, o(net, A)), /already retired/);
  await B.send(await G.prepareAgent(k1, P, o(net, A)));
  assert.equal((await G.agentOf(A, net.f)).retired, null, 'a new profile brings it back');
});

test('agent: copied or forged profiles do not count', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await MS.prepareKey(eve, o(net, R)));
  // R posts A's signed profile under its own address
  await B.send(await B.prepare(B.callSend(G.REGISTRY, G.profilePayload(k1, A, P)), o(net, R)));
  // A's profile with the name changed after signing
  const ed = G.profilePayload(k1, A, P); ed[16] ^= 1;
  await B.send(await B.prepare(B.callSend(G.REGISTRY, ed), o(net, A)));
  // signed by a key A never published
  await B.send(await B.prepare(B.callSend(G.REGISTRY, G.profilePayload(eve, A, { name: 'Fake' })), o(net, A)));
  assert.equal(await G.agentOf(A, net.f), null);
  assert.equal(await G.agentOf(R, net.f), null);
  // a retire signed by someone else changes nothing
  await B.send(await G.prepareAgent(k1, P, o(net, A)));
  await B.send(await B.prepare(B.callSend(G.REGISTRY, G.retirePayload(eve, A)), o(net, A)));
  assert.equal((await G.agentOf(A, net.f)).retired, null);
});

test('receipt: signed, checked, text optional, SLH-DSA optional', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await G.prepareAgent(k1, P, o(net, A)));
  const t = (await keyTime(net, A)) + 60_000;
  const r = G.signReceipt(k1, { agent: A, question: 'Does 0x9172 have a key?', answer: 'Yes, 894B-DE51.', sources: ['https://quantaquill.com/api/address/0x9172.json', ' '], t });
  assert.deepEqual(r.sources, ['https://quantaquill.com/api/address/0x9172.json']);
  let c = await G.checkReceipt(JSON.stringify(r), net.f);
  assert.equal(c.ok, true); assert.equal(c.status, 'current'); assert.equal(c.keyId, k1.id); assert.equal(c.slhOk, null);
  assert.equal(c.questionOk, true); assert.equal(c.profile.profile.name, 'Quill Agent');
  assert.match(G.why(c), /in force/);
  // without the text: only hashes
  const bare = G.signReceipt(k1, { agent: A, question: 'secret', answer: 'secret answer', t, keepText: false });
  assert.equal(bare.question, undefined);
  c = await G.checkReceipt(bare, net.f); assert.equal(c.ok, true); assert.equal(c.answerOk, null);
  // with SLH-DSA too
  const both = G.signReceipt(k1, { agent: A, question: 'q', answer: 'a', t, hash: true });
  c = await G.checkReceipt(both, net.f); assert.equal(c.ok, true); assert.equal(c.slhOk, true);
  const badSlh = { ...both, sig_hash: C.b64u(C.unb64u(both.sig_hash).map((x, i) => (i === 9 ? x ^ 1 : x))) };
  c = await G.checkReceipt(badSlh, net.f); assert.equal(c.ok, false); assert.equal(c.slhOk, false);
});

test('receipt: edits, wrong agent, wrong time and revoked keys fail', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await MS.prepareKey(eve, o(net, R)));
  const t0 = await keyTime(net, A), t = t0 + 60_000;
  const r = G.signReceipt(k1, { agent: A, question: 'q', answer: 'The answer.', sources: ['s1'], t });
  // the answer edited but its hash left alone
  let c = await G.checkReceipt({ ...r, answer: 'Another answer.' }, net.f); assert.equal(c.ok, false); assert.equal(c.answerOk, false); assert.match(G.why(c), /answer text/);
  // the answer and its hash both edited: the signature no longer checks out
  const ah = (s) => Buffer.from(sha3(new TextEncoder().encode(s))).toString('hex');
  c = await G.checkReceipt({ ...r, answer: 'Another answer.', answer_sha3: ah('Another answer.') }, net.f); assert.equal(c.ok, false); assert.equal(c.dsaOk, false);
  // a source added, the time moved, or the receipt claimed for another agent
  c = await G.checkReceipt({ ...r, sources: ['s1', 's2'] }, net.f); assert.equal(c.dsaOk, false);
  c = await G.checkReceipt({ ...r, t: t + 1 }, net.f); assert.equal(c.dsaOk, false);
  c = await G.checkReceipt({ ...r, agent: R }, net.f); assert.equal(c.ok, false); assert.equal(c.dsaOk, false);
  // signed by eve, claiming to be A
  c = await G.checkReceipt(G.signReceipt(eve, { agent: A, question: 'q', answer: 'a', t }), net.f); assert.equal(c.ok, false);
  // dated before the key was published
  c = await G.checkReceipt(G.signReceipt(k1, { agent: A, question: 'q', answer: 'a', t: t0 - 1000 }), net.f); assert.equal(c.status, 'before'); assert.equal(c.ok, false);
  // after a rotation, an old receipt still counts as 'earlier'; one dated after the old key was revoked does not
  await B.send(await MS.prepareRotation(k1, k2, o(net, A)));
  await B.send(await MS.prepareKey(k2, o(net, A)));
  c = await G.checkReceipt(r, net.f); assert.equal(c.ok, true); assert.equal(c.status, 'earlier');
  await B.send(await MS.prepareRevoke([], o(net, A))); // revokes k2, the key in force
  const h = await B.historyOf(A, net.f), k2t = h.keys[1];
  c = await G.checkReceipt(G.signReceipt(k2, { agent: A, question: 'q', answer: 'a', t: k2t.revoked.time + 1000 }), net.f);
  assert.equal(c.status, 'revoked'); assert.equal(c.ok, false);
  // shape errors
  assert.throws(() => G.parseReceipt('nope'), /not valid JSON/);
  assert.throws(() => G.parseReceipt({ v: 'other' }), /not a Quantaquill agent receipt/);
  assert.throws(() => G.parseReceipt({ ...r, chain: 1 }), /another chain/);
  assert.throws(() => G.parseReceipt({ ...r, sig: 'AAAA' }), /damaged/);
  assert.throws(() => G.signReceipt(k1, { agent: A, question: 'q', answer: ' ' }), /empty/);
  assert.throws(() => G.signReceipt(k1, { agent: A, answer: 'a', sources: Array(21).fill('x') }), /Up to 20/);
});
import { sha3_256 as sha3 } from '@noble/hashes/sha3.js';

test('agent: MCP tools read the registry and check receipts, read-only', async () => {
  const { server } = await import('../src/mcp.js');
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  await B.send(await G.prepareAgent(k1, P, o(net, A)));
  const s = server({ version: 't', f: net.f });
  const call = async (name, args) => (await s.handle({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } })).result;
  let r = await call('quill_agent', { address: A });
  assert.equal(r.isError, false); assert.equal(r.structuredContent.agent.name, 'Quill Agent'); assert.equal(r.structuredContent.agent.key_id, k1.id);
  r = await call('quill_agent', {}); assert.equal(r.structuredContent.agents.length, 1);
  r = await call('quill_agent', { address: R }); assert.equal(r.structuredContent.agent, null);
  const t = (await keyTime(net, A)) + 1000, rc = G.signReceipt(k1, { agent: A, question: 'q', answer: 'a', sources: ['https://quantaquill.com/api/'], t });
  r = await call('quill_receipt', { receipt: JSON.stringify(rc) });
  assert.equal(r.structuredContent.valid, true); assert.equal(r.structuredContent.agent_name, 'Quill Agent'); assert.match(r.content[0].text, /^Valid/);
  r = await call('quill_receipt', { receipt: JSON.stringify({ ...rc, answer: 'b' }) }); assert.equal(r.structuredContent.valid, false);
  r = await call('quill_receipt', { receipt: 'x' }); assert.equal(r.isError, true);
});
