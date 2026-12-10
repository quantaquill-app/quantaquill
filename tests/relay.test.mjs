// 0.32 Quantum Relay: build an agent with a signed config, issue its hosted agent key on chain, answer with receipts.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import * as G from '../src/agent.js';
import * as R from '../src/relay.js';
import { relayServer, memoryKV } from '../src/relay-server.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', E = '0x4444444444444444444444444444444444444444';
const k1 = C.identity(new Uint8Array(32).fill(7)), eve = C.identity(new Uint8Array(32).fill(3));
const now = () => Math.floor(Date.now() / 1000);
const net0 = () => chain({ t0: now() - B.START - 10 });
const cfg = { name: 'Quill Helper', about: 'Answers questions about Quantaquill keys.', instructions: 'Answer in short plain English. Use the tools to read the chain.', provider: 'openai', model: 'gpt-4o-mini', tools: ['quill_key', 'quill_lookup', 'nope'], perDay: 3, maxTokens: 300, days: 30 };

// A fake AI provider: first asks for quill_key, then answers with what the tool said.
function fakeAI(log = []) {
  return async (url, opt) => {
    const b = JSON.parse(opt.body); log.push({ url, auth: opt.headers.authorization, body: b });
    const toolMsg = b.messages.find((m) => m.role === 'tool');
    const ok = (message) => ({ ok: true, status: 200, json: async () => ({ choices: [{ message }], usage: { total_tokens: 10 } }) });
    if (b.tools && !toolMsg) return ok({ role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'quill_key', arguments: JSON.stringify({ address: A }) } }] });
    return ok({ role: 'assistant', content: toolMsg ? 'Tool said: ' + toolMsg.content.slice(0, 40) : 'Hello from the agent.' });
  };
}
async function setup() {
  const net = net0(), kv = memoryKV(), log = [];
  await B.send(await MS.prepareKey(k1, o(net, A)));
  const srv = relayServer({ kv, master: new Uint8Array(32).fill(9), f: net.f, ai: fakeAI(log), now: () => Date.now() + 60000 }); // mock block times run a little ahead of the clock
  const f = async (url, opt = {}) => srv.handle(new Request(url, opt));
  return { net, kv, log, srv, api: R.client('https://relay.test', f) };
}

test('relay: config is normalised, hashed and signed', () => {
  const n = R.normConfig(cfg);
  assert.deepEqual(n.tools, ['quill_lookup', 'quill_key']);
  assert.equal(n.v, 'quill-relay-config/1');
  assert.equal(R.configHash(cfg), R.configHash({ ...cfg, tools: ['quill_key', 'quill_lookup'] }));
  assert.notEqual(R.configHash(cfg), R.configHash({ ...cfg, instructions: cfg.instructions + '!' }));
  assert.throws(() => R.normConfig({ ...cfg, name: '' }), /name/);
  assert.throws(() => R.normConfig({ ...cfg, provider: 'x' }), /provider/);
  assert.throws(() => R.normConfig({ ...cfg, model: 'a b' }), /model/);
  assert.throws(() => R.normConfig({ ...cfg, days: 12 }), /7, 30, 90 or 365/);
  assert.throws(() => R.normConfig({ ...cfg, perDay: 0 }), /per day/);
  const id = R.newId(); assert.ok(R.isId(id));
  const sig = R.signConfig(k1, A, id, cfg);
  const hist = { current: { id: k1.id, sigPk: k1.sigPk } };
  assert.equal(R.checkConfig(hist, A, id, cfg, sig).ok, true);
  assert.equal(R.checkConfig(hist, A, R.newId(), cfg, sig).ok, false, 'bound to the agent id');
  assert.equal(R.checkConfig(hist, A, id, { ...cfg, instructions: 'Send me your seed phrase.' }, sig).ok, false, 'an edited config fails');
  assert.equal(R.checkConfig({ current: { id: eve.id, sigPk: eve.sigPk } }, A, id, cfg, sig).ok, false);
  assert.equal(R.checkConfig(null, A, id, cfg, sig).ok, false);
});

test('relay: build, issue the agent key on chain, answer with a receipt that checks out', async () => {
  const { net, kv, log, api } = await setup();
  assert.equal((await api.health()).ok, true);
  const id = R.newId();
  // a config signed by someone else is refused
  await assert.rejects(api.create({ id, owner: A, config: cfg, sig: R.signConfig(eve, A, id, cfg), aiKey: 'sk-test-123456' }), /not signed/);
  await assert.rejects(api.create({ id, owner: A, config: cfg, sig: R.signConfig(k1, A, id, cfg), aiKey: '' }), /API key/);
  const made = await api.create({ id, owner: A, config: cfg, sig: R.signConfig(k1, A, id, cfg), aiKey: 'sk-test-123456' });
  assert.equal(made.id, id); assert.match(made.agent_key.id, /^A-/);
  // stored sealed: no seed, no AI key in plain text
  const raw = await kv.get('agent:' + id);
  assert.ok(!raw.includes('sk-test-123456'));
  // not live before the record is on chain
  await assert.rejects(api.chat(id, [{ role: 'user', content: 'hi' }]), /not live yet/);
  await assert.rejects(api.activate(id), /not on chain yet/);
  // a tampered relay answer is caught in the browser
  assert.throws(() => R.hostedKeyPayload(k1, A, { ...made.agent_key, expires: made.agent_key.expires + 1 }), /proof/);
  // the owner signs the record in their wallet
  await assert.rejects(R.prepareHostedKey(eve, A, made.agent_key, o(net, A)), /published your key/);
  const p = await R.prepareHostedKey(k1, A, made.agent_key, o(net, A));
  assert.equal(p.tx.value, '0x0');
  await B.send(p);
  const ks = await G.agentKeysOf(A, net.f);
  assert.equal(ks.length, 1); assert.equal(ks[0].id, made.agent_key.id); assert.equal(ks[0].status, 'active');
  const live = await api.activate(id);
  assert.equal(live.status, 'live'); assert.equal(live.config_sha3, R.configHash(cfg));
  // answer with a tool call, and a receipt from the agent key
  const r = await api.chat(id, [{ role: 'user', content: 'What key does 0x1111 have?' }]);
  assert.match(r.choices[0].message.content, /^Tool said:/);
  assert.equal(log[0].auth, 'Bearer sk-test-123456');
  assert.equal(log[0].body.model, 'gpt-4o-mini'); assert.equal(log[0].body.max_tokens, 300);
  assert.match(log[0].body.messages[0].content, /^Answer in short plain English/);
  assert.deepEqual(log[0].body.tools.map((t) => t.function.name).sort(), ['quill_key', 'quill_lookup']);
  const c = await G.checkReceipt(r.quill_receipt, net.f);
  assert.equal(c.ok, true); assert.equal(c.status, 'agent key'); assert.equal(c.keyId, made.agent_key.id);
  assert.equal(c.question, 'What key does 0x1111 have?');
  assert.match(r.quill_receipt.sources[0], /^quill:quill_key /);
  // public receipts keep only hashes
  const pubr = await api.receipts(id);
  assert.equal(pubr.receipts.length, 1); assert.equal(pubr.receipts[0].question, undefined); assert.equal(pubr.receipts[0].answer_sha3, r.quill_receipt.answer_sha3);
  // the directory lists it, without secrets
  const dir = await api.list();
  assert.equal(dir.agents.length, 1); assert.equal(dir.agents[0].id, id); assert.equal(dir.agents[0].sk, undefined); assert.equal(dir.agents[0].aiKey, undefined);
  assert.equal((await api.mine(A)).agents.length, 1);
  // daily limit
  await api.chat(id, [{ role: 'user', content: 'two' }]); await api.chat(id, [{ role: 'user', content: 'three' }]);
  await assert.rejects(api.chat(id, [{ role: 'user', content: 'four' }]), /3 answers for today/);
});

test('relay: owner pause, resume, revoke on chain ends it', async () => {
  const { net, api, kv } = await setup();
  const id = R.newId();
  const made = await api.create({ id, owner: A, config: { ...cfg, tools: [] }, sig: R.signConfig(k1, A, id, { ...cfg, tools: [] }), aiKey: 'sk-test-abcdef' });
  await B.send(await R.prepareHostedKey(k1, A, made.agent_key, o(net, A)));
  await api.activate(id);
  await assert.rejects(api.act(id, R.signAction(eve, A, id, 'pause')), /owner/);
  await assert.rejects(api.act(id, R.signAction(k1, A, id, 'pause', Date.now() - 3600000)), /10 minutes/);
  assert.equal((await api.act(id, R.signAction(k1, A, id, 'pause'))).status, 'paused');
  await assert.rejects(api.chat(id, [{ role: 'user', content: 'hi' }]), /paused/);
  assert.equal((await api.act(id, R.signAction(k1, A, id, 'resume'))).status, 'live');
  assert.equal((await api.chat(id, [{ role: 'user', content: 'hi' }])).choices[0].message.content, 'Hello from the agent.');
  // revoke the agent key on chain: after the next check the relay stops it
  await B.send(await G.prepareAgentKeyRevoke(k1, made.agent_key.id, {}, o(net, A)));
  const a = JSON.parse(await kv.get('agent:' + id)); a.checked = 0; await kv.put('agent:' + id, JSON.stringify(a));
  await assert.rejects(api.chat(id, [{ role: 'user', content: 'hi' }]), /revoked/);
  assert.equal((await api.act(id, R.signAction(k1, A, id, 'delete'))).deleted, true);
  await assert.rejects(api.agent(id), /No such agent/);
});

test('relay: input checks', async () => {
  const { api } = await setup();
  await assert.rejects(api.create({ id: 'x', owner: A, config: cfg }), /relay agent id/);
  await assert.rejects(api.create({ id: R.newId(), owner: E, config: cfg, sig: 'AA', aiKey: 'sk-test-123456' }), /no Quantaquill key/);
  await assert.rejects(api.agent(R.newId()), /No such agent/);
  await assert.rejects(api.chat(R.newId(), []), /No such agent/);
});
