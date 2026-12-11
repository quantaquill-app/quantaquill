// 0.34 Quantum Lens: search across Journal, Memory and files, and check answers against their sources.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as L from '../src/lens.js';

const data = {
  notes: [
    { id: 'a', title: 'Trip plan', body: 'Book the train for Friday. Pack the charger. The hotel late check-in is at 23:00.', t: 3 },
    { id: 'b', title: 'Groceries', body: 'Milk, eggs, bread and coffee beans.', t: 2 },
    { id: 'e', title: '', body: '   ', t: 1 },
  ],
  memory: { on: true, facts: [{ id: 'f1', text: 'My sister is Ana', t: 5 }, { id: 'f2', text: 'I take the 8:10 train', t: 6 }], chats: [{ id: 'c1', title: 'Names for a club', t: 4, msgs: [{ role: 'user', content: 'Names for a reading club?' }, { role: 'assistant', content: 'Page Turners, Night Readers.' }] }] },
};
const files = [{ id: 'x', name: 'lease.txt', text: 'The rent is 950 EUR per month. The deposit is two months of rent. Pets are allowed with a 200 EUR fee.' }];

test('lens: gather reads every source and skips empty notes', () => {
  const d = L.gather(data, files);
  assert.deepEqual(d.map((x) => x.id), ['n:a', 'n:b', 'm:facts', 'c:c1', 'f:x']);
  assert.match(d.find((x) => x.kind === 'memory').text, /sister is Ana/);
  assert.match(d.find((x) => x.kind === 'chat').text, /^You: Names/);
  assert.deepEqual(L.gather(data, files, { journal: false, file: false }).map((x) => x.kind), ['memory', 'chat']);
  assert.deepEqual(L.stats(d), { journal: 2, memory: 1, chat: 1, file: 1 });
  assert.deepEqual(L.gather({}, []), []);
});

test('lens: passages split long text on sentence ends and keep the source', () => {
  const long = Array.from({ length: 40 }, (_, i) => `Sentence number ${i} talks about lattices.`).join(' ');
  const ps = L.passages([{ id: 'n:z', kind: 'journal', title: 'Long', text: long, t: 1, ref: 'z' }], 200);
  assert.ok(ps.length > 5);
  assert.ok(ps.every((p) => p.text.length <= 200 && p.doc === 'n:z' && p.ref === 'z'));
  assert.equal(ps.map((p) => p.text).join(' '), long);
  const big = L.passages([{ id: 'f:y', kind: 'file', title: 'y', text: 'x'.repeat(1300), t: 0 }], 600);
  assert.deepEqual(big.map((p) => p.text.length), [600, 600, 100]);
});

test('lens: search ranks the passage that answers, across kinds', () => {
  const ps = L.passages(L.gather(data, files));
  const r = L.search(ps, 'How much is the rent deposit?');
  assert.equal(r[0].kind, 'file'); assert.ok(r[0].hit.includes('rent') && r[0].hit.includes('deposit'));
  assert.equal(L.search(ps, 'When is the late check-in at the hotel?')[0].title, 'Trip plan');
  assert.equal(L.search(ps, 'Who is my sister?')[0].kind, 'memory');
  assert.equal(L.search(ps, 'reading club names')[0].kind, 'chat');
  assert.deepEqual(L.search(ps, 'the and of'), []);
  assert.deepEqual(L.search(ps, 'volcano'), []);
  assert.ok(L.search(ps, 'train', 1).length === 1);
  assert.deepEqual(L.terms('Trains, the TRAIN and libraries'), ['train', 'train', 'library']);
});

test('lens: checkAnswer keeps cited, matching sentences and drops made-up ones', () => {
  const ps = L.passages(L.gather(data, files)); const hits = L.search(ps, 'rent deposit');
  const p = L.prompt('How much is the rent?', hits);
  assert.match(p, /^Sources:\n\[1\] \(File · lease\.txt\) The rent is 950 EUR/); assert.match(p, /Question: How much is the rent\?$/);
  const ok = L.checkAnswer('The rent is 950 EUR per month [1].', hits, 'rent');
  assert.equal(ok.ai, true); assert.equal(ok.text, 'The rent is 950 EUR per month [1].'); assert.deepEqual(ok.cites, [1]);
  const badNum = L.checkAnswer('The rent is 1200 EUR per month [1].', hits, 'How much is the rent?');
  assert.equal(badNum.ai, false); assert.match(badNum.text, /950 EUR per month \[1\]\./); assert.match(badNum.note, /did not match/);
  const noCite = L.checkAnswer('The rent is 950 EUR per month.', hits, 'rent');
  assert.equal(noCite.ai, false);
  const wrongSrc = L.checkAnswer('The rent is 950 EUR per month [7].', hits, 'rent');
  assert.equal(wrongSrc.ai, false);
  assert.deepEqual(L.checkAnswer("Your sources don't say.", hits, 'x'), { text: "Your sources don't say.", cites: [], ai: true });
  assert.equal(L.quote(hits, 'volcano').text, "Your sources don't say.");
});

test('lens: files must be text and not too big; html is reduced to text', () => {
  const te = new TextEncoder();
  assert.equal(L.fileText('a.md', te.encode('# Hi\nthere')), '# Hi\nthere');
  assert.throws(() => L.fileText('a.pdf', te.encode('x')), /text files/);
  assert.throws(() => L.fileText('a.txt', new Uint8Array(L.MAX_FILE_TEXT + 1)), /Too big/);
  assert.throws(() => L.fileText('a.txt', new Uint8Array([0, 1, 2, 3])), /text file/);
  assert.equal(L.fileText('p.html', te.encode('<p>Rent&nbsp;is <b>950</b></p><script>x()</script>')).trim(), 'Rent is 950');
  assert.equal(L.isText('NOTES.TXT'), true); assert.equal(L.isText('x.qqf'), false);
});

test('lens: marks splits out the hit words', () => {
  assert.deepEqual(L.marks('Book the trains now', ['train']), [['Book the ', false], ['trains', true], [' now', false]]);
  assert.deepEqual(L.marks('nothing', ['x']), [['nothing', false]]);
});
