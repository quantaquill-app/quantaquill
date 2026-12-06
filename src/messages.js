// Quantum Messages (0.13): write to a 0x address, encrypted to the Quantaquill key it published.
//
// 1. The recipient publishes their key card once (QuillBook Key record, with an ML-DSA-65 proof).
// 2. Quantum Lookup finds that key from their address.
// 3. The message is sealed in this browser with X-Wing (ML-KEM-768 + X25519) and AES-256-GCM, and signed with
//    ML-DSA-65. It is sealed to the recipient and to you, so you can read what you sent.
// 4. Only the ciphertext goes on chain, in a QuillBook Message record. Prepared, simulated, you sign.
// Public: who wrote to whom, when, and the size. Private: the words.
import * as C from './crypto.js';
import * as B from './book.js';

export const MAX_TEXT = 4000;

// pure: seal a message for a recipient key (from B.keyOf / B.readKey) and for yourself
export function sealMessage(me, to, recipientKey, text) {
  const t = String(text || '').trim();
  if (!t) throw new Error('Write a message first.');
  if (t.length > MAX_TEXT) throw new Error(`Messages up to ${MAX_TEXT.toLocaleString('en-US')} characters.`);
  if (!recipientKey?.kemPk) throw new Error('This address has no published key.');
  const env = C.seal(me, [{ kemPk: recipientKey.kemPk }, { kemPk: me.kemPk }], { text: t }, { k: 'qqm1', to: to.toLowerCase() });
  const box = C.unb64u(env);
  if (box.length > B.MAX_BOX) throw new Error('The sealed message is too large. Make it shorter.');
  return box;
}
// Your current key and, after a rotation (0.15), the keys before it. Old messages stay sealed to old keys.
export const myKeys = (me) => [me, ...(me?.old || [])];
// pure: open one Message record with your key, or an earlier one. Returns null if it was not sealed to you.
export function openMessage(me, box) {
  const env = C.b64u(box);
  for (const k of myKeys(me)) {
    try { const o = C.open(k, env); return { text: String(o.payload.text || ''), to: o.meta.to, t: o.meta.t, signer: o.fromPk, signerId: C.signerId(o.fromPk), by: k === me ? 'current' : 'earlier' }; }
    catch (e) { if (/altered/.test(e.message)) return null; }
  }
  return null;
}
const same = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

// Read the messages to (or from) an address and open the ones sealed to your keys.
// For each, checks the ML-DSA key that signed it against the sender's key history: their current key, an earlier
// key used while it was in force, or a key used after it was revoked.
export async function list(me, addr, { sent = false, f = fetch } = {}) {
  const a = addr.toLowerCase(), pad = '0x' + a.slice(2).padStart(64, '0');
  const ls = await B.logs(sent ? [B.TOPIC.message, null, pad] : [B.TOPIC.message, pad], f);
  const keys = {}, out = [];
  for (const l of ls.reverse()) {
    const from = '0x' + l.topics[2].slice(-40), to = '0x' + l.topics[1].slice(-40);
    const m = openMessage(me, B.logBytes(l.data));
    const blk = await B.rpc('eth_getBlockByNumber', [l.blockNumber, false], f);
    const row = { from, to, tx: l.transactionHash, block: parseInt(l.blockNumber, 16), time: parseInt(blk.timestamp, 16) * 1000 };
    if (!m) { out.push({ ...row, open: false }); continue; }
    if (!(from in keys)) keys[from] = await B.historyOf(from, f).catch(() => null);
    const h = keys[from], st = B.signerStatus(h, m.signer, row.block);
    out.push({ ...row, open: true, text: m.text, signerId: m.signerId, signer: st, hasKey: !!h?.current, keyMatch: st === 'current' || st === 'earlier' ? true : h?.current ? false : null, mine: myKeys(me).some((k) => same(m.signer, k.sigPk)) });
  }
  return out;
}

// Write: find the recipient's key, seal, prepare and simulate. Then B.send(p) asks your wallet to sign.
export async function prepareMessage(me, to, text, opts = {}) {
  const t = String(to).trim().toLowerCase();
  if (!B.isAddr(t)) throw new Error('Enter the full 0x address you are writing to.');
  const k = await B.keyOf(t, opts.f);
  if (!k) throw new Error('This address has not published a Quantaquill key yet, so nothing can be sealed to it. Ask them to publish their key on the Messages page.');
  if (k.revoked) throw new Error('This address revoked its key, so nothing will be sealed to it. Ask them to publish a new one.');
  const box = sealMessage(me, t, k, text);
  const p = await B.prepare(B.callSend(t, box), opts);
  return { ...p, to: t, key: k, size: box.length };
}
export async function prepareKey(me, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  return { ...(await B.prepare(B.callKey(B.keyPayload(me, from)), { ...opts, from })), owner: from };
}

// ---------- Quantum Key Rotation (0.15) ----------
// Rotate: two QuillBook records, both 0 ETH. First the OLD key signs the new key over (a "QQR1" record), then the
// new key card is published. Each is prepared, simulated, and signed in your wallet.
export async function prepareRotation(oldKey, newKey, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f);
  if (!cur || cur.id !== oldKey.id) throw new Error(cur ? `${B.short(from)} has a different key published (${cur.id}). A rotation has to start from the key that is published.` : `${B.short(from)} has no key published yet. Publish your key instead; there is nothing to rotate.`);
  if (cur.revoked) throw new Error('That key was revoked, so it can no longer sign over to a new one. Publish the new key on its own.');
  return { ...(await B.prepare(B.callKey(B.rotatePayload(oldKey, newKey.card, from)), { ...opts, from })), owner: from };
}
// Revoke the key an address has published. With the key in hand the revocation is signed by it; without it
// (lost), it rests on the wallet alone, and says so.
export async function prepareRevoke(keys, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  const cur = await B.keyOf(from, opts.f);
  if (!cur) throw new Error(`${B.short(from)} has no key published, so there is nothing to revoke.`);
  if (cur.revoked) throw new Error('That key is already revoked.');
  const signer = (keys || []).find((k) => k && k.id === cur.id) || null;
  return { ...(await B.prepare(B.callKey(B.revokePayload(cur.card, from, signer)), { ...opts, from })), owner: from, key: cur, signed: !!signer };
}
