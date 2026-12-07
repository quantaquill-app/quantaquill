// 0.21 Quantum Release: QUILLSUMS signed with ML-DSA-65 and SLH-DSA, checked offline, recorded on chain, and the CLI.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as B from '../src/book.js';
import * as MS from '../src/messages.js';
import * as C from '../src/crypto.js';
import * as W from '../src/witness.js';
import * as CS from '../src/cosign.js';
import * as R from '../src/release.js';
import { chain, o } from './chain.mjs';

const A = '0x1111111111111111111111111111111111111111', X = '0x3333333333333333333333333333333333333333';
const k1 = C.identity(new Uint8Array(32).fill(7)), k2 = C.identity(new Uint8Array(32).fill(8));
const bin = new Uint8Array(4000).map((_, i) => (i * 13 + 5) & 255), tar = new TextEncoder().encode('source code\n');
const H = (b) => W.fileHash(b);
const entries = [{ name: 'app-linux-x64', hash: H(bin) }, { name: 'src/app.tar.gz', hash: H(tar) }];
const T = 1765000123456;

test('release: QUILLSUMS is sha256sum format, sorted, same files give the same bytes', () => {
  const s = R.makeSums([...entries].reverse(), { project: 'my-app', version: 'v1.2.0' });
  const text = new TextDecoder().decode(s);
  assert.equal(text, `# Quantaquill release manifest v1 · check with: quill release verify\n# project: my-app\n# version: v1.2.0\n${H(bin)}  app-linux-x64\n${H(tar)}  src/app.tar.gz\n`);
  assert.deepEqual(R.makeSums(entries, { project: 'my-app', version: 'v1.2.0' }), s);
  const m = R.parseSums(s); assert.equal(m.project, 'my-app'); assert.equal(m.version, 'v1.2.0'); assert.equal(m.files.length, 2);
  assert.equal(new TextDecoder().decode(R.makeSums(entries)).split('\n')[1], `${H(bin)}  app-linux-x64`, 'project and version are optional');
});

test('release: names and labels are checked', () => {
  for (const n of ['../evil', '/etc/passwd', 'C:/x', 'a//b', 'a/./b', 'line\nbreak', '', 'QUILLSUMS', 'QUILLSUMS.qqw'])
    assert.throws(() => R.makeSums([{ name: n, hash: H(bin) }]), /cannot be listed|not a file name/);
  assert.equal(R.cleanName('.\\dist\\app.exe'), 'dist/app.exe');
  assert.throws(() => R.makeSums([{ name: 'a', hash: H(bin) }, { name: 'a', hash: H(tar) }]), /listed twice/);
  assert.throws(() => R.makeSums([]), /at least one file/);
  assert.throws(() => R.makeSums([{ name: 'a', hash: 'xyz' }]), /64 characters/);
  assert.throws(() => R.makeSums(entries, { version: 'v1\nv2' }), /one line/);
  assert.throws(() => R.parseSums(new TextEncoder().encode('abc  def\n')), /not a QUILLSUMS/);
  const s = new TextDecoder().decode(R.makeSums(entries));
  assert.throws(() => R.parseSums(new TextEncoder().encode(s + 'garbage\n')), /damaged/);
  assert.throws(() => R.parseSums(new TextEncoder().encode(s.replace('app-linux-x64', '../x'))), /not a file name/);
});

test('release: signed twice, checked offline, every file and the key', () => {
  const r = R.signRelease(k1, entries, { project: 'my-app', version: 'v1.2.0', t: T });
  assert.equal(r.id, k1.id); assert.equal(r.t, T); assert.equal(r.hash, H(r.sums));
  const have = { 'app-linux-x64': H(bin), 'src/app.tar.gz': H(tar) };
  let c = R.checkRelease(r.sums, r.proof, have, { key: k1.id });
  assert.equal(c.ok, true); assert.equal(c.dsaOk, true); assert.equal(c.slhOk, true); assert.equal(c.proofOk, true); assert.equal(c.keyOk, true);
  assert.equal(c.version, 'v1.2.0'); assert.ok(c.files.every((f) => f.state === 'ok'));
  assert.equal(R.checkRelease(r.sums, r.proof, have, { key: k1.id.toLowerCase() }).keyOk, true, 'key match ignores case');
  // no key pinned: passes, but says it was not pinned
  c = R.checkRelease(r.sums, r.proof, have); assert.equal(c.ok, true); assert.equal(c.keyOk, null);
  // signed by another key than the one pinned
  c = R.checkRelease(r.sums, r.proof, have, { key: k2.id }); assert.equal(c.ok, false); assert.equal(c.keyOk, false);
  // a changed file, a missing file
  const b2 = bin.slice(); b2[9] ^= 1;
  c = R.checkRelease(r.sums, r.proof, { ...have, 'app-linux-x64': H(b2) }); assert.equal(c.ok, false); assert.equal(c.files[0].state, 'changed');
  c = R.checkRelease(r.sums, r.proof, { 'app-linux-x64': H(bin) }); assert.equal(c.ok, false); assert.equal(c.files[1].state, 'missing');
  // a QUILLSUMS edited to list a different hash no longer matches its proof
  const ed = new TextEncoder().encode(new TextDecoder().decode(r.sums).replace(H(bin), H(b2)));
  c = R.checkRelease(ed, r.proof, { ...have, 'app-linux-x64': H(b2) }); assert.equal(c.ok, false); assert.equal(c.proofOk, false);
  // a proof made by k2 over the same QUILLSUMS checks out, but not as k1
  const r2 = R.signRelease(k2, entries, { project: 'my-app', version: 'v1.2.0', t: T });
  assert.deepEqual(r2.sums, r.sums);
  assert.equal(R.checkRelease(r2.sums, r2.proof, have, { key: k1.id }).ok, false);
  assert.throws(() => R.signRelease({ ...k1, hashSk: null }, entries), /no SLH-DSA key/);
});

test('release: recorded on chain with the same record as Witness, found from QUILLSUMS', async () => {
  const net = chain();
  await B.send(await MS.prepareKey(k1, o(net, A)));
  const r = R.signRelease(k1, entries, { version: 'v1.2.0', t: T });
  assert.equal((await R.releaseRecords(r.sums, r.proof, net.f)).recorded, false);
  await B.send(await R.prepareRelease(k1, r.proof, o(net, A)));
  const box = B.logBytes(net.logs[1].data); assert.equal(box.length, 3385); assert.equal(B.boxKind(box), 'witness');
  const s = await R.releaseRecords(r.sums, r.proof, net.f);
  assert.equal(s.recorded, true); assert.deepEqual(s.by, [A]); assert.equal(s.rows[0].status, 'current');
  // someone else re-posting the record does not count for them
  await B.send(await B.prepare(B.callSend(s.address, W.witnessPayload(r.proof)), o(net, X)));
  const s2 = await R.releaseRecords(r.sums, r.proof, net.f); assert.deepEqual(s2.by, [A]);
  // after the key is revoked, a new record made with it does not count
  await B.send(await MS.prepareRevoke([k1], o(net, A)));
  const r3 = R.signRelease(k1, entries, { version: 'v1.2.1', t: T + 5 });
  await B.send(await B.prepare(B.callSend(CS.fileAddress(r3.hash), W.witnessPayload(r3.proof)), o(net, A)));
  assert.equal((await R.releaseRecords(r3.sums, r3.proof, net.f)).recorded, false);
});

test('release: CLI signs a folder and checks it offline (sign, verify, pin, tamper)', () => {
  const here = path.dirname(fileURLToPath(import.meta.url)), cli = path.join(here, '../cli/quill.mjs');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'qqr-')), rel = path.join(tmp, 'dist'), home = path.join(tmp, 'home');
  fs.mkdirSync(path.join(rel, 'docs'), { recursive: true });
  fs.writeFileSync(path.join(rel, 'app.bin'), bin); fs.writeFileSync(path.join(rel, 'docs', 'README.txt'), tar);
  const env = { ...process.env, QUILL_KEY: path.join(home, 'key.json'), QUILL_PASSPHRASE: 'correct horse battery staple' };
  const run = (...a) => spawnSync(process.execPath, [cli, ...a], { env, encoding: 'utf8', input: '' });
  let r = run('key', 'new'); assert.equal(r.status, 0, r.stderr);
  const id = /([0-9A-F]{4}(?:-[0-9A-F]{4}){4})/.exec(run('key', 'show').stdout)[1];
  r = run('release', 'sign', rel, '--project', 'demo', '--version', 'v0.1.0'); assert.equal(r.status, 0, r.stderr);
  assert.ok(fs.existsSync(path.join(rel, 'QUILLSUMS')) && fs.existsSync(path.join(rel, 'QUILLSUMS.qqw')));
  assert.match(fs.readFileSync(path.join(rel, 'QUILLSUMS'), 'utf8'), /  docs\/README\.txt\n$/);
  r = run('release', 'verify', rel, '--key', id); assert.equal(r.status, 0, r.stdout + r.stderr); assert.match(r.stdout, /Release checks out/);
  r = run('release', 'verify', rel); assert.equal(r.status, 0); assert.match(r.stdout, /no key pinned/);
  r = run('release', 'verify', rel, '--key', k2.id); assert.equal(r.status, 1); assert.match(r.stdout, /not the key you pinned/);
  fs.writeFileSync(path.join(rel, 'extra.txt'), 'hello'); r = run('release', 'verify', rel, '--key', id); assert.equal(r.status, 0); assert.match(r.stdout, /extra\.txt · not in the release/);
  fs.appendFileSync(path.join(rel, 'app.bin'), 'x'); r = run('release', 'verify', rel, '--key', id); assert.equal(r.status, 1); assert.match(r.stdout, /✗ app\.bin · changed/);
  fs.rmSync(path.join(rel, 'app.bin')); r = run('release', 'verify', rel, '--key', id); assert.equal(r.status, 1); assert.match(r.stdout, /✗ app\.bin · missing/);
  r = run('release', 'sign', rel); assert.equal(r.status, 1, 'never overwrites an existing QUILLSUMS');
  fs.rmSync(tmp, { recursive: true, force: true });
});
