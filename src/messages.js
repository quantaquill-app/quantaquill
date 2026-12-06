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
// pure: open one Message record with your key. Returns null if it was not sealed to you.
export function openMessage(me, box) {
  try { const o = C.open(me, C.b64u(box)); return { text: String(o.payload.text || ''), to: o.meta.to, t: o.meta.t, signer: o.fromPk, signerId: C.signerId(o.fromPk) }; }
  catch { return null; }
}
const same = (a, b) => a && b && a.length === b.length && a.every((x, i) => x === b[i]);

// Read the messages to (or from) an address and open the ones sealed to your key.
// For each, checks that the ML-DSA key that signed it is the key the sender published.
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
    if (!(from in keys)) keys[from] = await B.keyOf(from, f).catch(() => null);
    const k = keys[from];
    out.push({ ...row, open: true, text: m.text, signerId: m.signerId, keyMatch: k ? same(k.sigPk, m.signer) : null, mine: same(m.signer, me.sigPk) });
  }
  return out;
}

// Write: find the recipient's key, seal, prepare and simulate. Then B.send(p) asks your wallet to sign.
export async function prepareMessage(me, to, text, opts = {}) {
  const t = String(to).trim().toLowerCase();
  if (!B.isAddr(t)) throw new Error('Enter the full 0x address you are writing to.');
  const k = await B.keyOf(t, opts.f);
  if (!k) throw new Error('This address has not published a Quantaquill key yet, so nothing can be sealed to it. Ask them to publish their key on the Messages page.');
  const box = sealMessage(me, t, k, text);
  const p = await B.prepare(B.callSend(t, box), opts);
  return { ...p, to: t, key: k, size: box.length };
}
export async function prepareKey(me, opts = {}) {
  const from = opts.from || (await B.account(opts.eth));
  return { ...(await B.prepare(B.callKey(B.keyPayload(me, from)), { ...opts, from })), owner: from };
}
