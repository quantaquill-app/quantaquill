// 0.22 Quantum Seal: sealed answers, opened later, signed or as an anonymous holder.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as snarkjs from 'snarkjs';
import * as B from '../src/book.js';
import * as C from '../src/crypto.js';
import * as MS from '../src/messages.js';
import * as TS from '../src/timeseal.js';
import * as PS from '../src/pass.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', R = '0x2222222222222222222222222222222222222222', E = '0x3333333333333333333333333333333333333333';
const ka = C.identity(new Uint8Array(32).fill(7)), kr = C.identity(new Uint8Array(32).fill(8)), ke = C.identity(new Uint8Array(32).fill(9));
const TOPIC = 'Which feature next? Vote by Dec 15';
const salt = (n) => new Uint8Array(32).fill(n);
const nowOf = async (net) => (1765000000 + parseInt((await (await net.f('', { body: JSON.stringify({ method: 'eth_blockNumber', params: [] }) })).json()).result, 16)) * 1000;

test('seal: commitment hides the answer and cannot be changed; opening code round-trips', () => {
  const s = TS.makeSeal(TOPIC, 'Dual Sign', 1e12, salt(1));
  assert.equal(s.commitment.length, 64);
  assert.notEqual(s.commitment, TS.makeSeal(TOPIC, 'Dual Sign', 1e12, salt(2)).commitment); // salt hides equal answers
  assert.notEqual(s.commitment, TS.makeSeal(TOPIC, 'Dual Sign!', 1e12, salt(1)).commitment);
  const back = TS.readCode(s.code); assert.equal(back.commitment, s.commitment); assert.equal(back.text, 'Dual Sign');
  assert.throws(() => TS.readCode('qql1:xx'), /damaged/); assert.throws(() => TS.readCode('hello'), /starts with qql1/);
  assert.throws(() => TS.makeSeal('', 'x', 1), /topic/); assert.throws(() => TS.makeSeal(TOPIC, 'x'.repeat(281), 1), /280 bytes/);
  assert.equal(TS.topicAddress(TOPIC), TS.topicAddress('  ' + TOPIC + ' ')); assert.notEqual(TS.topicAddress(TOPIC), TS.topicAddress(TOPIC + '?'));
  // records parse back
  const op = TS.readSeal(TS.openPayload(s)); assert.equal(op.kind, 'open'); assert.equal(op.text, 'Dual Sign'); assert.equal(op.commitment, s.commitment);
  assert.equal(B.boxKind(TS.openPayload(s)), 'seal');
});

test('seal: signed seals, opened after the time, counted once per author; early and wrong openings do not count', async () => {
  const net = chain();
  for (const [k, a] of [[ka, A], [kr, R], [ke, E]]) await B.send(await MS.prepareKey(k, o(net, a)));
  const opens = (await nowOf(net)) + 20000; // 20 blocks from now (1 block = 1 s on the test chain)
  const sa = TS.makeSeal(TOPIC, 'Dual Sign', opens, salt(1)), sr = TS.makeSeal(TOPIC, 'Quantum Security', opens, salt(2)), se = TS.makeSeal(TOPIC, 'Dual Sign', opens, salt(3));
  await B.send(await TS.prepareSigned(ka, sa, o(net, A)));
  await B.send(await TS.prepareSigned(kr, sr, o(net, R)));
  await assert.rejects(TS.prepareSigned(kr, se, o(net, E)), /different key/);
  await B.send(await TS.prepareSigned(ke, se, o(net, E)));
  await B.send(await TS.prepareSigned(ka, TS.makeSeal(TOPIC, 'Quantum Security', opens, salt(4)), o(net, A))); // A again: not counted
  // E opens early (before the time): shown, not counted
  await B.send(await TS.prepareOpen(se, o(net, E)));
  let s = await TS.sealsFor(TOPIC, { f: net.f });
  assert.equal(s.seals.length, 4); assert.equal(s.counted, 3); assert.equal(s.opened, 0); assert.equal(s.early, 1); assert.equal(s.waiting, 2);
  assert.ok(s.seals.every((x) => x.mode === 'signed' && x.valid)); assert.equal(s.seals[3].counted, false);
  // a wrong text for A's commitment is ignored
  await B.send(await B.prepare(B.callSend(TS.topicAddress(TOPIC), TS.openPayload({ ...sa, text: 'Quantum Security' })), o(net, R)));
  for (let i = 0; i < 20; i++) await B.send(await B.prepare(B.callSend(R, new Uint8Array([1, 2, 3])), o(net, R))); // let blocks pass
  // after the time: A's opening is posted by someone else (anyone with the code can)
  await B.send(await TS.prepareOpen(TS.readCode(sa.code), o(net, R)));
  await B.send(await TS.prepareOpen(sr, o(net, R)));
  s = await TS.sealsFor(TOPIC, { f: net.f });
  assert.equal(s.opened, 2); assert.equal(s.early, 1); assert.equal(s.waiting, 0);
  assert.deepEqual(s.tally, { 'Dual Sign': 1, 'Quantum Security': 1 });
  assert.equal(s.seals[0].opened.text, 'Dual Sign'); assert.equal(s.seals[0].opened.by, R); assert.equal(s.seals[0].keyId, ka.id);
  // other topics are separate
  assert.equal((await TS.sealsFor(TOPIC + '?', { f: net.f })).seals.length, 0);
});

test('seal: copied or forged signed seals do not count', async () => {
  const net = chain();
  for (const [k, a] of [[ka, A], [ke, E]]) await B.send(await MS.prepareKey(k, o(net, a)));
  const sa = TS.makeSeal(TOPIC, 'Dual Sign', 1e12, salt(1));
  // E posts A's signed payload as its own
  await B.send(await B.prepare(B.callSend(TS.topicAddress(TOPIC), TS.signedPayload(ka, A, sa)), o(net, E)));
  // E signs for another topic and posts under this one
  const other = TS.makeSeal('Another topic', 'Dual Sign', 1e12, salt(1));
  await B.send(await B.prepare(B.callSend(TS.topicAddress(TOPIC), TS.signedPayload(ke, E, other)), o(net, E)));
  const s = await TS.sealsFor(TOPIC, { f: net.f });
  assert.equal(s.seals.length, 2); assert.equal(s.counted, 0); assert.ok(s.seals.every((x) => x.status === null && !x.valid));
});

test('seal: as an anonymous holder with a real ZK holder pass, one counted seal per holder', { timeout: 120000 }, async () => {
  const net = chain(), H = '0x4444444444444444444444444444444444444444', H2 = '0x5555555555555555555555555555555555555555';
  const secret = 123456789n, secret2 = 987654321n, w = (a) => '0x' + a.slice(2).padStart(64, '0'), amt = (n) => '0x' + (BigInt(n) * 10n ** 18n).toString(16).padStart(64, '0');
  const zero = '0x' + '0'.repeat(40), log = (i, from, to, v) => ({ blockNumber: '0x' + (PS.MINT_BLOCK + i).toString(16), logIndex: '0x0', topics: ['t', w(from), w(to)], data: v });
  const transfers = [log(0, zero, H, amt(2_000_000)), log(1, zero, H2, amt(5_000_000)), log(2, H, PS.keyAddr(PS.keyOf(secret)), '0x0'), log(3, H2, PS.keyAddr(PS.keyOf(secret2)), '0x0')];
  PS.useLogs(async () => transfers); PS.useSnark(snarkjs);
  const realFetch = globalThis.fetch; globalThis.fetch = net.f;
  try {
    const vkey = JSON.parse(fs.readFileSync('zk/quillpass.vkey.json', 'utf8'));
    const checkPass = (p) => PS.verifyPass(PS.encode(p), { vkey });
    const seal = TS.makeSeal(TOPIC, 'Dual Sign', 1e12, salt(5));
    const mk = (sec, addr, s) => PS.makePass({ secret: sec, addr, scope: TS.passScope(TOPIC), message: TS.passMessage(Buffer.from(s.commitment, 'hex'), s.opens), wasm: 'zk/quillpass.wasm', zkey: 'zk/quillpass.zkey' });
    const p1 = await mk(secret, H, seal);
    // sent from a fresh wallet, not the holder's
    await B.send(await TS.prepareHolder(seal, p1.pass, o(net, E)));
    // the same holder again (new answer): same nullifier, not counted
    const seal2 = TS.makeSeal(TOPIC, 'Quantum Security', 1e12, salt(6));
    await B.send(await TS.prepareHolder(seal2, (await mk(secret, H, seal2)).pass, o(net, A)));
    // a second holder
    const seal3 = TS.makeSeal(TOPIC, 'Quantum Security', 1e12, salt(7));
    await B.send(await TS.prepareHolder(seal3, (await mk(secret2, H2, seal3)).pass, o(net, A)));
    // a pass made for another seal is refused, and if posted anyway it does not count
    await assert.rejects(TS.prepareHolder(seal3, p1.pass, o(net, A)), /different seal/);
    await B.send(await B.prepare(B.callSend(TS.topicAddress(TOPIC), TS.holderPayload(seal3, p1.pass)), o(net, A)));
    const s = await TS.sealsFor(TOPIC, { f: net.f, checkPass });
    assert.equal(s.seals.length, 4);
    assert.deepEqual(s.seals.map((x) => x.valid), [true, true, true, false]);
    assert.deepEqual(s.seals.map((x) => x.counted), [true, false, true, false]);
    assert.equal(s.seals[0].nullifier, s.seals[1].nullifier); assert.notEqual(s.seals[0].nullifier, s.seals[2].nullifier);
    assert.equal(s.seals[0].holder.size, 2); assert.match(s.seals[3].holder.why, /different topic or answer/);
    // without a pass checker, holder seals are listed but not counted
    assert.equal((await TS.sealsFor(TOPIC, { f: net.f })).counted, 0);
  } finally { globalThis.fetch = realFetch; await globalThis.curve_bn128?.terminate?.(); } // snarkjs worker threads would keep the test alive
});
