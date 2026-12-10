// 0.33 Quantum Memory: facts and kept chats, inside the sealed data blob.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as M from '../src/memory.js';
import * as C from '../src/crypto.js';

test('memory: ensure fills defaults and keeps what is there', () => {
  const d = {}; const m = M.ensure(d);
  assert.deepEqual(m, { on: false, facts: [], chats: [] });
  const d2 = { memory: { on: true, facts: [{ id: 'a', text: 'x', t: 1 }] } };
  assert.equal(M.ensure(d2).on, true); assert.equal(d2.memory.facts.length, 1); assert.deepEqual(d2.memory.chats, []);
});

test('memory: add, dedupe and remove facts', () => {
  const m = M.ensure({});
  const f = M.addFact(m, '  My sister is   Ana. ', 10);
  assert.equal(f.text, 'My sister is Ana');
  assert.equal(M.addFact(m, 'my sister is ana', 20).id, f.id);
  assert.equal(m.facts.length, 1); assert.equal(m.facts[0].t, 20);
  assert.throws(() => M.addFact(m, '   '), /Write something/);
  assert.throws(() => M.addFact(m, 'x'.repeat(301)), /300/);
  assert.equal(M.removeFact(m, f.id), true); assert.equal(m.facts.length, 0);
  for (let i = 0; i < M.MAX_FACTS; i++) M.addFact(m, 'fact ' + i);
  assert.throws(() => M.addFact(m, 'one more'), /full/);
});

test('memory: parseRemember', () => {
  assert.equal(M.parseRemember('Remember that my sister is Ana'), 'my sister is Ana');
  assert.equal(M.parseRemember('remember: I take the 8:10 train'), 'I take the 8:10 train');
  assert.equal(M.parseRemember('please remember I like tea'), 'I like tea');
  assert.equal(M.parseRemember('Do you remember my sister?'), null);
  assert.equal(M.parseRemember('What is ML-KEM?'), null);
});

test('memory: recall ranks by shared words, and "me" questions get recent facts', () => {
  const m = M.ensure({});
  M.addFact(m, 'My sister is Ana', 1); M.addFact(m, 'I take the 8:10 train to work', 2); M.addFact(m, 'Favourite tea is jasmine', 3);
  assert.deepEqual(M.recall(m, 'Which train do I take?').map((f) => f.text)[0], 'I take the 8:10 train to work');
  assert.equal(M.recall(m, 'What is the capital of France?').length, 0);
  assert.equal(M.recall(m, 'Suggest a gift for me', 2).length, 2);
  const p = M.promptWith(m, 'What tea should I buy?');
  assert.match(p.prompt, /jasmine/); assert.match(p.prompt, /Message: What tea should I buy\?$/);
  assert.equal(M.promptWith(m, 'Explain lattices').prompt, 'Explain lattices');
});

test('memory: chats are kept, titled, capped and removed', () => {
  const m = M.ensure({});
  assert.equal(M.upsertChat(m, 'c1', [{ role: 'assistant', content: 'hi' }]), null);
  const c = M.upsertChat(m, 'c1', [{ role: 'user', content: 'Plan a weekend in Lisbon for two people who like old trams' }, { role: 'assistant', content: 'Day 1…' }], 5);
  assert.equal(c.title.length <= 60, true); assert.equal(c.msgs.length, 2);
  M.upsertChat(m, 'c1', [...c.msgs, { role: 'user', content: 'and food?' }, { role: 'assistant', content: 'Pastéis.' }], 6);
  assert.equal(m.chats.length, 1); assert.equal(m.chats[0].msgs.length, 4); assert.equal(m.chats[0].t0, 5);
  for (let i = 0; i < M.MAX_CHATS + 5; i++) M.upsertChat(m, 'x' + i, [{ role: 'user', content: 'q' + i }], 100 + i);
  assert.equal(m.chats.length, M.MAX_CHATS); assert.equal(m.chats.some((x) => x.id === 'c1'), false);
  assert.equal(M.removeChat(m, 'x54'), true);
  assert.deepEqual(M.stats(M.forgetAll(m)), { facts: 0, chats: 0, msgs: 0 });
});

test('memory: stored only inside the sealed blob; a wrong key cannot open it', () => {
  const me = C.identity(new Uint8Array(32).fill(9)), eve = C.identity(new Uint8Array(32).fill(4));
  const data = { notes: [] }; const m = M.ensure(data); m.on = true; M.addFact(m, 'My PIN hint is the blue door');
  const blob = C.aeadSeal(me.notesKey, C.utf8(JSON.stringify(data)), C.utf8('data'));
  assert.equal(C.fromUtf8(blob).includes('blue door'), false);
  const back = JSON.parse(C.fromUtf8(C.aeadOpen(me.notesKey, blob, C.utf8('data'))));
  assert.equal(back.memory.facts[0].text, 'My PIN hint is the blue door');
  assert.throws(() => C.aeadOpen(eve.notesKey, blob, C.utf8('data')));
});
