import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../src/crypto.js';
import * as F from '../src/files.js';
import * as B from '../src/book.js';
import { chain } from './chain.mjs';

const id = () => C.identity(C.newSeed());
const owner = id(), g1 = id(), g2 = id(), g3 = id(), heir = id();
const ADDR = '0x' + 'ab'.repeat(20), OTHER = '0x' + 'cd'.repeat(20);
const data = new TextEncoder().encode('my last wishes');
const sealWill = (days = 90) => F.sealFile(owner, [], data, { name: 'will.txt', guardians: { need: 2, keys: [g1, g2, g3], will: { addr: ADDR.toUpperCase().replace('0X', '0x'), days } } });

test('will: the rule is in the signed header and checked', () => {
  const s = sealWill(30), e = F.inspectFile(s);
  assert.deepEqual(e.guard.will, { a: ADDR, d: 30 });
  assert.ok(e.signed);
  assert.throws(() => F.sealFile(owner, [], data, { guardians: { need: 2, keys: [g1, g2], will: { addr: ADDR, days: 3 } } }), /7 to 3650/);
  assert.throws(() => F.sealFile(owner, [], data, { guardians: { need: 2, keys: [g1, g2], will: { addr: '0x12', days: 30 } } }), /0x address/);
  // changing the days breaks the signature (same length: 30 → 99)
  const t = s.slice(); const i = Buffer.from(t).indexOf('"d":30'); t[i + 4] = 0x39; t[i + 5] = 0x39;
  assert.equal(F.inspectFile(t).signed, false);
  assert.throws(() => F.releaseShare(g1, t, heir, { will: F.willStatus(F.inspectFile(t), null, Date.now() + 200 * F.DAY) }), /changed/);
});

test('will: status counts from the seal time or the newest check-in', () => {
  const e = F.inspectFile(sealWill(90)), t0 = e.meta.t;
  let st = F.willStatus(e, null, t0 + 10 * F.DAY);
  assert.equal(st.quietDays, 10); assert.equal(st.leftDays, 80); assert.equal(st.due, false); assert.equal(st.checkedIn, false);
  st = F.willStatus(e, { time: t0 + 50 * F.DAY }, t0 + 100 * F.DAY);
  assert.equal(st.quietDays, 50); assert.equal(st.due, false); assert.ok(st.checkedIn);
  st = F.willStatus(e, { time: t0 - 5 * F.DAY }, t0 + 91 * F.DAY); // an older check-in doesn't count
  assert.equal(st.due, true); assert.equal(st.checkedIn, false);
  assert.equal(F.willStatus(F.inspectFile(F.sealFile(owner, [], data, { guardians: { need: 2, keys: [g1, g2] } })), null), null);
});

test('will: guardians cannot release early; after the limit 2 of 3 open it', () => {
  const s = sealWill(90), e = F.inspectFile(s), t0 = e.meta.t;
  assert.throws(() => F.releaseShare(g1, s, heir), (x) => x.code === 'will' && /check the owner/.test(x.message));
  assert.throws(() => F.releaseShare(g1, s, heir, { will: F.willStatus(e, null, t0 + 20 * F.DAY) }), (x) => x.code === 'will' && /20 of 90 days/.test(x.message) && /70 days/.test(x.message));
  // a status for another address or file is refused
  assert.throws(() => F.releaseShare(g1, s, heir, { will: { ...F.willStatus(e, null, t0 + 99 * F.DAY), addr: OTHER } }), /check the owner/);
  const late = F.willStatus(e, null, t0 + 91 * F.DAY);
  const r1 = F.releaseShare(g1, s, heir, { will: late }), r3 = F.releaseShare(g3, s, heir, { will: late });
  const shares = [r1, r3].map((r) => F.readRelease(heir, r.text, e).share);
  assert.deepEqual(F.openFile(heir, s, { shares }).data, data);
});

test('will: check-in records on chain and lastCheckin reads the newest', async () => {
  const c = chain();
  assert.equal(await B.lastCheckin(ADDR, c.f), null);
  assert.match(B.callCheckin(ADDR), new RegExp('^0x[0-9a-f]{8}' + B.KIND.checkin + '0{56}' + B.checkinHash(ADDR) + '$'));
  c.mine({ from: ADDR, data: B.callCheckin(ADDR) });
  c.mine({ from: OTHER, data: B.callCheckin(OTHER) });
  c.mine({ from: ADDR, data: B.callNote(B.KIND.checkin, 'ff'.repeat(32)) }); // wrong hash: not a check-in
  const h = c.mine({ from: ADDR, data: B.callCheckin(ADDR) });
  const l = await B.lastCheckin(ADDR, c.f);
  assert.equal(l.count, 2); assert.equal(l.tx, h); assert.ok(l.time > 0);
  assert.equal(B.kindName(B.KIND.checkin), 'checkin');
});
