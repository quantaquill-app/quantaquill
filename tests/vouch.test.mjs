// 0.19 Quantum Vouch: signed public statements about an address, withdrawable, checked against key history (0.15).
import test from 'node:test';
import assert from 'node:assert/strict';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import * as V from '../src/vouch.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', R = '0x2222222222222222222222222222222222222222', S = '0x3333333333333333333333333333333333333333';
const k1 = C.identity(new Uint8Array(32).fill(7)), k2 = C.identity(new Uint8Array(32).fill(8)), k3 = C.identity(new Uint8Array(32).fill(9)), eve = C.identity(new Uint8Array(32).fill(3));
const keys = async (net, pairs) => { for (const [k, a] of pairs) await B.send(await MS.prepareKey(k, o(net, a))); };

test('vouch: two vouches for one address, found from either side, kept out of the inbox', async () => {
  const net = chain();
  await keys(net, [[k1, A], [k2, R], [k3, S]]);
  await B.send(await V.prepareVouch(k1, S, 'I have worked with them.', o(net, A)));
  await B.send(await V.prepareVouch(k2, S.toUpperCase().replace('0X', '0x'), '  This is their real address.  ', o(net, R)));
  const s = await V.vouchesFor(S, net.f);
  assert.equal(s.active, 2); assert.deepEqual(s.rows.map((r) => r.by), [A, R]);
  assert.equal(s.rows[1].text, 'This is their real address.'); assert.equal(s.rows[0].status, 'current'); assert.equal(s.rows[0].keyId, k1.id);
  const by = await V.vouchesBy(A, net.f); assert.equal(by.active, 1); assert.equal(by.rows[0].to, S);
  assert.equal((await MS.list(k3, S, { f: net.f })).length, 0, 'a vouch is not a message');
  const a = await B.byAddress(A, net.f); assert.equal(a.sent, 0);
  await assert.rejects(V.prepareVouch(k1, S, 'Again.', o(net, A)), /already vouch/);
  await assert.rejects(V.prepareVouch(k1, A, 'Me.', o(net, A)), /your own address/);
});

test('vouch: text and key checks', async () => {
  assert.throws(() => V.normText('   '), /Write the statement/);
  assert.throws(() => V.normText('x'.repeat(281)), /up to 280/);
  assert.equal(V.normText('a‮b​ c'), 'ab c');
  const box = V.vouchPayload(k1, A, S, 'Héllo');
  assert.equal(box.length, 7 + 6 + 3309); assert.equal(B.boxKind(box), 'vouch'); assert.equal(V.readVouch(box).text, 'Héllo');
  assert.equal(V.readVouch(box.slice(0, -1)), null);
  const net = chain();
  await assert.rejects(V.prepareVouch(k1, S, 'Hi.', o(net, A)), /no Quantaquill key/);
  await keys(net, [[k1, A]]);
  await assert.rejects(V.prepareVouch(k2, S, 'Hi.', o(net, A)), /different key/);
  await assert.rejects(V.prepareVouch(k1, '0x12', 'Hi.', o(net, A)), /0x address/);
});

test('vouch: copied, edited or forged vouches do not count', async () => {
  const net = chain();
  await keys(net, [[k1, A], [eve, R]]);
  // R posts A's signed vouch under its own address
  await B.send(await B.prepare(B.callSend(S, V.vouchPayload(k1, A, S, 'I know who controls this address.')), o(net, R)));
  // R edits the text of a vouch A signed
  const ed = V.vouchPayload(k1, A, S, 'They kept their word with me.'); ed[7] = 0x74;
  await B.send(await B.prepare(B.callSend(S, ed), o(net, A)));
  // A's vouch for S replayed onto another subject
  await B.send(await B.prepare(B.callSend(R, V.vouchPayload(k1, A, S, 'I have worked with them.')), o(net, A)));
  assert.equal((await V.vouchesFor(S, net.f)).active, 0);
  assert.equal((await V.vouchesFor(R, net.f)).active, 0);
  assert.ok((await V.vouchesFor(S, net.f)).rows.every((r) => r.status === null));
});

test('vouch: withdraw by the key or by the wallet; only the writer can withdraw', async () => {
  const net = chain();
  await keys(net, [[k1, A], [k2, R]]);
  await B.send(await V.prepareVouch(k1, S, 'I have worked with them.', o(net, A)));
  let row = (await V.vouchesFor(S, net.f)).rows[0];
  await assert.rejects(V.prepareWithdraw(k2, row, o(net, R)), /Switch your wallet/);
  // someone else posts a withdrawal for A's vouch: ignored
  await B.send(await B.prepare(B.callSend(S, V.withdrawPayload(k2, R, S, row.tx)), o(net, R)));
  assert.equal((await V.vouchesFor(S, net.f)).active, 1);
  await B.send(await V.prepareWithdraw(k1, row, o(net, A)));
  row = (await V.vouchesFor(S, net.f)).rows[0];
  assert.equal(row.active, false); assert.equal(row.withdrawn.signed, true);
  await assert.rejects(V.prepareWithdraw(k1, row, o(net, A)), /already withdrawn/);
  // a new vouch is allowed after withdrawing; this one is withdrawn by the wallet alone
  await B.send(await V.prepareVouch(k1, S, 'They kept their word with me.', o(net, A)));
  const s = await V.vouchesFor(S, net.f); assert.equal(s.active, 1);
  await B.send(await V.prepareWithdraw(null, s.rows[1], o(net, A)));
  const s2 = await V.vouchesFor(S, net.f); assert.equal(s2.active, 0); assert.equal(s2.rows[1].withdrawn.signed, false);
});

test('vouch: made before a rotation still counts; made after revocation does not', async () => {
  const net = chain();
  await keys(net, [[k1, A]]);
  await B.send(await V.prepareVouch(k1, S, 'I have worked with them.', o(net, A)));
  await B.send(await MS.prepareRotation(k1, k2, o(net, A))); await B.send(await MS.prepareKey(k2, o(net, A)));
  let s = await V.vouchesFor(S, net.f); assert.equal(s.rows[0].status, 'earlier'); assert.equal(s.active, 1);
  await B.send(await MS.prepareRevoke([k2], o(net, A)));
  await B.send(await B.prepare(B.callSend(R, V.vouchPayload(k2, A, R, 'This is their real address.')), o(net, A)));
  s = await V.vouchesFor(R, net.f); assert.equal(s.rows[0].status, 'revoked'); assert.equal(s.active, 0);
});
