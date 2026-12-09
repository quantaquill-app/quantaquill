// Quantum Agent (0.27): a quantum-safe identity for an AI agent, and signed receipts for what it answers.
//
// 1. Register. One QuillBook record, 0 ETH, sent to the agent registry address (the last 20 bytes of
//    keccak256("quantaquill.agent/v1")), from the address that published the agent's key:
//      profile  "QQI1" || 0x01 || length (u16, big-endian) || profile JSON (UTF-8) || ML-DSA-65 signature
//      retire   "QQI1" || 0x00 || ML-DSA-65 signature
//    Profile JSON: {"v":1,"name":…,"url":…,"about":…}. The signature covers the chain, the owner address and
//    SHA3-256 of the JSON bytes, and is checked against the owner's key history (0.15). The newest profile that
//    checks out is the one that counts; a later retire marks the agent retired.
// 2. Receipts. The agent signs each answer with its key, on its own machine, with no transaction:
//      quantaquill.agent-receipt/v1\nchain:4663\nagent:<address>\nt:<ms>\nquestion:<sha3 hex>\nanswer:<sha3 hex>\nsources:<sha3 hex>\n
//    signed with ML-DSA-65 (FIPS 204), and optionally also with SLH-DSA-SHA2-128f (FIPS 205, hash-based). The receipt
//    is a small JSON file. The question and answer text may be left out (only their hashes are signed), so a receipt
//    can be shown without showing what was asked.
// 3. Checking a receipt reads the agent's key history from the chain: the key that signed it must be one this address
//    published, in force at the receipt's time (published before it, not revoked before it).
// What a receipt proves: this agent's key signed this answer to this question, citing these sources. The time is the
//    agent's own clock; notarize the receipt file (0.12) to prove it existed by a block time. It does not prove that
//    the answer is true.
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';
import { keccak_256, sha3_256 } from '@noble/hashes/sha3.js';
import * as B from './book.js';
import { b64u, unb64u } from './crypto.js';

const te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const TAG = te.encode('QQI1'), SIG = 3309, SIG2 = 17088;
export const REGISTRY = '0x' + hx(keccak_256(te.encode('quantaquill.agent/v1'))).slice(-40);
export const LIMIT = { name: 60, url: 200, about: 280, question: 8000, answer: 16000, source: 300, sources: 20 };
export const EXT = '.qqr.json';
export const FORMAT = 'quill-receipt/1';

const clean = (s) => String(s ?? '').replace(/[\u0000-\u0008\u000b-\u001f\u007f​-‏‪-‮⁦-⁩]/g, '').trim();
const bytes = (s) => te.encode(s).length;
const vfy = (alg, sig, m, pk) => { try { return alg.verify(sig, m, pk); } catch { return false; } };
const counts = (s) => s === 'current' || s === 'earlier';

// ---------- profile (pure) ----------
export function normProfile(p = {}) {
  const name = clean(p.name).replace(/\s+/g, ' '), url = clean(p.url), about = clean(p.about);
  if (!name) throw new Error('Give the agent a name.');
  if (bytes(name) > LIMIT.name) throw new Error(`A name is up to ${LIMIT.name} bytes.`);
  if (url && (!/^https:\/\/[^\s/$.?#][^\s]*$/i.test(url) || bytes(url) > LIMIT.url)) throw new Error(`A link starts with https:// and is up to ${LIMIT.url} bytes.`);
  if (bytes(about) > LIMIT.about) throw new Error(`What it does is up to ${LIMIT.about} bytes. This is ${bytes(about)}.`);
  return { v: 1, name, url, about };
}
const pjson = (p) => te.encode(JSON.stringify({ v: 1, name: p.name, url: p.url, about: p.about }));
const pmsg = (owner, j) => cat(te.encode(`quantaquill.agent/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\n`), sha3_256(j));
const rmsg = (owner) => te.encode(`quantaquill.agent-retire/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\n`);

export function profilePayload(me, owner, profile) {
  const j = pjson(normProfile(profile));
  return cat(TAG, Uint8Array.of(1, j.length >> 8, j.length & 255), j, dsa.sign(pmsg(owner, j), me.sigSk));
}
export const retirePayload = (me, owner) => cat(TAG, Uint8Array.of(0), dsa.sign(rmsg(owner), me.sigSk));

// Reads a registry box. Returns { kind: 'profile', profile, json, sig } or { kind: 'retire', sig }, or null.
export function readAgent(box) {
  if (!(box instanceof Uint8Array) || box.length < 5 || !TAG.every((x, i) => box[i] === x)) return null;
  if (box[4] === 0) return box.length === 5 + SIG ? { kind: 'retire', sig: box.slice(5) } : null;
  if (box[4] !== 1 || box.length < 7) return null;
  const n = (box[5] << 8) | box[6];
  if (box.length !== 7 + n + SIG) return null;
  const json = box.slice(7, 7 + n);
  let p; try { p = JSON.parse(td.decode(json)); } catch { return null; }
  let norm; try { norm = normProfile(p); } catch { return null; }
  if (p.v !== 1 || hx(pjson(norm)) !== hx(json)) return null; // only the exact form this code writes
  return { kind: 'profile', profile: norm, json, sig: box.slice(7 + n) };
}

// ---------- registry (network) ----------
// Every registry record, checked against its owner's key history. Returns agents keyed by owner, oldest first.
async function check(ls, f) {
  const t = await B.times(ls, f), hist = {}, out = {};
  const histOf = async (a) => { if (!(a in hist)) hist[a] = await B.historyOf(a, f).catch(() => null); return hist[a]; };
  for (const l of ls) {
    const r = readAgent(B.logBytes(l.data)); if (!r) continue;
    const owner = B.addrOf(l.topics[2]), at = B.base(l, t), hs = await histOf(owner);
    const m = r.kind === 'profile' ? pmsg(owner, r.json) : rmsg(owner);
    const k = hs ? hs.keys.slice().reverse().find((x) => vfy(dsa, r.sig, m, x.sigPk)) : null;
    const status = k ? B.signerStatus(hs, k.sigPk, at.block) : null;
    if (!counts(status)) continue;
    const a = (out[owner] ||= { owner, profile: null, since: null, updated: null, retired: null, records: 0, key: hs.current ? { id: hs.current.id, revoked: !!hs.current.revoked } : null });
    a.records++;
    if (r.kind === 'profile') { a.profile = r.profile; a.updated = at; a.signedBy = k.id; if (!a.since || a.retired) a.since = at; a.retired = null; }
    else if (a.profile) a.retired = at;
  }
  return Object.values(out).filter((a) => a.profile);
}
// The registered agent of an address, or null.
export async function agentOf(addr, f = fetch) {
  if (!B.isAddr(addr)) throw new Error('That is not a 0x address.');
  const a = addr.trim().toLowerCase();
  return (await check(await B.logs([B.TOPIC.message, B.topicAddr(REGISTRY), B.topicAddr(a)], f), f))[0] || null;
}
// Every registered agent, newest update first. Retired agents are included, marked.
export async function agents(f = fetch) {
  return (await check(await B.logs([B.TOPIC.message, B.topicAddr(REGISTRY)], f), f)).sort((x, y) => y.updated.block - x.updated.block);
}
async function ownKey(me, opts) {
  const from = opts.from || (await B.account(opts.eth)), cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== me.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). Use the address that published your key, or publish it first.` : `${B.short(from)} has no Quantaquill key published. Publish your key on the Keys page first: the agent signs with it.`);
  if (cur.revoked) throw new Error('Your published key is revoked. Publish a new key first.');
  return from;
}
// Register or update an agent: prepared and simulated, then you sign in your wallet.
export async function prepareAgent(me, profile, opts = {}) {
  const p = normProfile(profile), from = await ownKey(me, opts);
  return { ...(await B.prepare(B.callSend(REGISTRY, profilePayload(me, from, p)), { ...opts, from })), owner: from, profile: p };
}
export async function prepareRetire(me, opts = {}) {
  const from = await ownKey(me, opts), a = await agentOf(from, opts.f);
  if (!a) throw new Error(`${B.short(from)} has no registered agent.`);
  if (a.retired) throw new Error('This agent is already retired.');
  return { ...(await B.prepare(B.callSend(REGISTRY, retirePayload(me, from)), { ...opts, from })), owner: from };
}

// ---------- receipts (pure) ----------
const h3 = (s) => hx(sha3_256(te.encode(s)));
function normSources(list) {
  const s = (Array.isArray(list) ? list : list == null || list === '' ? [] : String(list).split(/\r?\n/)).map(clean).filter(Boolean);
  if (s.length > LIMIT.sources) throw new Error(`Up to ${LIMIT.sources} sources.`);
  for (const x of s) if (bytes(x) > LIMIT.source) throw new Error(`A source is up to ${LIMIT.source} bytes.`);
  return s;
}
const rcMsg = (r) => te.encode(`quantaquill.agent-receipt/v1\nchain:${B.CHAIN.id}\nagent:${r.agent}\nt:${r.t}\nquestion:${r.question_sha3}\nanswer:${r.answer_sha3}\nsources:${h3(JSON.stringify(r.sources))}\n`);

// me: the agent's key. agent: the address that published it. hash: also sign with SLH-DSA (adds 17 KB).
// keepText: false leaves the question and answer out of the receipt, keeping only their hashes.
export function signReceipt(me, { agent, question, answer, sources = [], t = Date.now(), hash = false, keepText = true }) {
  if (!B.isAddr(agent)) throw new Error('The agent address is a full 0x address.');
  if (!me?.sigSk) throw new Error('Unlock the agent key first.');
  if (hash && !me.hashSk) throw new Error('This key has no SLH-DSA key.');
  const q = String(question ?? ''), a = String(answer ?? '');
  if (!a.trim()) throw new Error('The answer is empty.');
  if (bytes(q) > LIMIT.question || bytes(a) > LIMIT.answer) throw new Error(`Questions up to ${LIMIT.question} bytes and answers up to ${LIMIT.answer}.`);
  if (!Number.isSafeInteger(t) || t < 0) throw new Error('The time is not valid.');
  const r = { v: FORMAT, chain: B.CHAIN.id, agent: agent.toLowerCase(), t, time: new Date(t).toISOString(), key: me.id, question_sha3: h3(q), answer_sha3: h3(a), sources: normSources(sources) };
  if (keepText) { r.question = q; r.answer = a; }
  const m = rcMsg(r);
  r.sig = b64u(dsa.sign(m, me.sigSk));
  if (hash) r.sig_hash = b64u(slh.sign(m, me.hashSk));
  return r;
}
// Parses a receipt (object or JSON text) and checks its shape. Throws with a plain reason.
export function parseReceipt(x) {
  let r = x;
  if (typeof x === 'string') { try { r = JSON.parse(x); } catch { throw new Error('This is not a receipt: it is not valid JSON.'); } }
  if (!r || typeof r !== 'object' || r.v !== FORMAT) throw new Error('This is not a Quantaquill agent receipt.');
  if (r.chain !== B.CHAIN.id) throw new Error('This receipt is for another chain.');
  if (!B.isAddr(r.agent || '') || r.agent !== r.agent.toLowerCase()) throw new Error('The receipt has no valid agent address.');
  if (!Number.isSafeInteger(r.t) || r.t < 0) throw new Error('The receipt time is not valid.');
  for (const k of ['question_sha3', 'answer_sha3']) if (!/^[0-9a-f]{64}$/.test(r[k] || '')) throw new Error('The receipt is damaged.');
  if (!Array.isArray(r.sources) || r.sources.some((s) => typeof s !== 'string') || hx(te.encode(JSON.stringify(normSources(r.sources)))) !== hx(te.encode(JSON.stringify(r.sources)))) throw new Error('The receipt sources are damaged.');
  if (typeof r.sig !== 'string' || (r.sig_hash != null && typeof r.sig_hash !== 'string')) throw new Error('The receipt has no signature.');
  let sig, sig2 = null;
  try { sig = unb64u(r.sig); if (r.sig_hash != null) sig2 = unb64u(r.sig_hash); } catch { throw new Error('The receipt signature is damaged.'); }
  if (sig.length !== SIG || (sig2 && sig2.length !== SIG2)) throw new Error('The receipt signature is damaged.');
  return { r, sig, sig2 };
}
// Checks a receipt against one key history (from historyOf). Pure, so it can run on a snapshot too.
export function checkReceiptWith(receipt, hist) {
  const { r, sig, sig2 } = parseReceipt(receipt), m = rcMsg(r);
  const qOk = r.question == null ? null : typeof r.question === 'string' && h3(r.question) === r.question_sha3;
  const aOk = r.answer == null ? null : typeof r.answer === 'string' && h3(r.answer) === r.answer_sha3;
  const keys = hist?.keys || [], k = keys.slice().reverse().find((x) => vfy(dsa, sig, m, x.sigPk)) || null;
  let status = null;
  if (k) {
    const from = k.since || k.time;
    status = r.t < from ? 'before' : k.revoked && k.revoked.time <= r.t ? 'revoked' : k === hist.current && !k.revoked ? 'current' : 'earlier';
  }
  const dsaOk = !!k, slhOk = sig2 ? !!k && vfy(slh, sig2, m, k.hashPk) : null;
  const keyOk = status === 'current' || status === 'earlier';
  const ok = dsaOk && keyOk && qOk !== false && aOk !== false && slhOk !== false;
  return { ok, agent: r.agent, t: r.t, keyId: k ? k.id : null, claimedKey: typeof r.key === 'string' ? r.key : null, status, dsaOk, slhOk, questionOk: qOk, answerOk: aOk, sources: r.sources, question: typeof r.question === 'string' ? r.question : null, answer: typeof r.answer === 'string' ? r.answer : null, question_sha3: r.question_sha3, answer_sha3: r.answer_sha3 };
}
// Checks a receipt against the chain: the agent's key history and its registered profile.
export async function checkReceipt(receipt, f = fetch) {
  const { r } = parseReceipt(receipt);
  const [hist, agent] = await Promise.all([B.historyOf(r.agent, f), agentOf(r.agent, f).catch(() => null)]);
  return { ...checkReceiptWith(receipt, hist), profile: agent };
}
// One line on why a receipt did or did not check out.
export function why(c) {
  if (c.ok) return `Signed by ${c.keyId}, the key ${c.status === 'current' ? 'this address has in force' : 'this address had in force at that time'}.`;
  if (!c.dsaOk) return 'No key this address ever published made this signature. The receipt was changed, or signed by someone else.';
  if (c.status === 'before') return 'The key that signed it was published after the time the receipt claims.';
  if (c.status === 'revoked') return 'The key that signed it was revoked before the time the receipt claims.';
  if (c.questionOk === false) return 'The question text does not match the hash that was signed.';
  if (c.answerOk === false) return 'The answer text does not match the hash that was signed.';
  if (c.slhOk === false) return 'The SLH-DSA signature does not check out.';
  return 'It does not check out.';
}
