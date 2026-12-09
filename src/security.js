// Quantum Security (0.23): how quantum-safe are you? One score from 0 to 100, from eleven checks in three groups:
// your wallet on Robinhood Chain, your Quantaquill key, and this device. Read-only: it reads the public chain and
// this browser, and nothing is signed or sent.
//
// It is a checklist, not a guarantee. No ECDSA wallet is quantum-safe today; the most a wallet can do is keep its
// public key hidden (never sent a transaction), keep funds off a revealed key, and link itself to a quantum-safe key.
import * as B from './book.js';

export const QUILL = '0x311b566423288605b008b82f6c307bb3e57d7537';
const CLAIM = B.KIND.claim;

// Facts about a wallet, from the public chain only.
export async function walletFacts(addr, { f = fetch } = {}) {
  const a = String(addr || '').trim().toLowerCase();
  if (!B.isAddr(a)) throw new Error('Enter a full 0x address (42 characters).');
  const bal = '0x70a08231' + a.slice(2).padStart(64, '0');
  const [nonce, code, eth, quill, notes, history] = await Promise.all([
    B.rpc('eth_getTransactionCount', [a, 'latest'], f), B.rpc('eth_getCode', [a, 'latest'], f), B.rpc('eth_getBalance', [a, 'latest'], f),
    B.rpc('eth_call', [{ to: QUILL, data: bal }, 'latest'], f).catch(() => '0x0'),
    B.logs([B.TOPIC.note, B.topicAddr(a)], f), B.historyOf(a, f),
  ]);
  const big = (h) => (h && h !== '0x' ? BigInt(h) : 0n);
  const contract = !!code && code !== '0x';
  return {
    addr: a, kind: contract ? 'contract' : parseInt(nonce, 16) > 0 ? 'exposed' : 'hidden', sent: parseInt(nonce, 16),
    eth: big(eth), quill: big(quill), claims: notes.filter((l) => l.topics[2].slice(2, 10) === CLAIM).length, history,
  };
}

// Facts about this device, from the browser. `hasKey`: a Quantaquill key is stored here (always passphrase-locked).
export async function deviceFacts({ nav = globalThis.navigator, hasKey = false, secure = globalThis.isSecureContext } = {}) {
  let persisted = null; try { persisted = nav?.storage?.persisted ? await nav.storage.persisted() : null; } catch { persisted = null; }
  return { secure: !!secure, persisted, hasKey: !!hasKey };
}

const fmt = (wei) => { const s = (Number(wei / 10n ** 12n) / 1e6); return s >= 1000 ? Math.round(s).toLocaleString('en-US') : String(+s.toFixed(4)); };

// The score. wallet: walletFacts() or null (not checked). device: deviceFacts() or null. mineId: the fingerprint of
// the key on this device, or null. Checks that do not apply (or were not checked) are left out of the maximum.
export function score({ wallet = null, device = null, mineId = null } = {}) {
  const C = [];
  const add = (group, id, label, max, got, state, detail, fix = '') => C.push({ group, id, label, max, got, state, detail, fix });
  const na = (group, id, label, max, detail) => C.push({ group, id, label, max, got: 0, state: 'na', detail, fix: '' });
  // ---- wallet (40)
  if (!wallet) for (const [id, l, m] of [['hidden', 'Wallet key not revealed', 20], ['funds', 'No funds on a revealed key', 10], ['claim', 'Wallet linked to a quantum-safe key', 10]]) na('wallet', id, l, m, 'Connect or paste a wallet address to check.');
  else {
    if (wallet.kind === 'contract') {
      na('wallet', 'hidden', 'Wallet key not revealed', 20, 'This is a contract. It has no private key of its own.');
      na('wallet', 'funds', 'No funds on a revealed key', 10, 'This is a contract.');
    } else if (wallet.kind === 'hidden') {
      add('wallet', 'hidden', 'Wallet key not revealed', 20, 20, 'ok', 'This address has never sent a transaction, so only a hash of its public key is known.');
      add('wallet', 'funds', 'No funds on a revealed key', 10, 10, 'ok', 'The key is not revealed, so nothing here sits on a revealed key.');
    } else {
      add('wallet', 'hidden', 'Wallet key not revealed', 20, 0, 'bad', `This address has sent ${wallet.sent} transaction${wallet.sent === 1 ? '' : 's'}, so its public key is on chain. A large enough quantum computer could one day target it.`, 'Keep long-term funds on a fresh address that has never sent a transaction.');
      const held = wallet.eth > 0n || wallet.quill > 0n;
      add('wallet', 'funds', 'No funds on a revealed key', 10, held ? 0 : 10, held ? 'warn' : 'ok', held ? `It holds ${fmt(wallet.eth)} ETH and ${fmt(wallet.quill)} QUILL on a revealed key.` : 'It holds no ETH or QUILL.', held ? 'Funds you will not move for years are better on an address whose key was never revealed.' : '');
    }
    add('wallet', 'claim', 'Wallet linked to a quantum-safe key', 10, wallet.claims ? 10 : 0, wallet.claims ? 'ok' : 'bad', wallet.claims ? `${wallet.claims} claim record${wallet.claims === 1 ? '' : 's'} on QuillBook bind this wallet to an ML-DSA-65 key.` : 'No claim record on QuillBook from this wallet.', wallet.claims ? '' : 'Make a claim on this page (step 2): a wallet signature and your ML-DSA-65 key, one 0 ETH record.');
  }
  // ---- Quantaquill key (40)
  if (!device) na('key', 'device', 'Quantum-safe key on this device', 15, 'Not checked.');
  else add('key', 'device', 'Quantum-safe key on this device', 15, device.hasKey ? 15 : 0, device.hasKey ? 'ok' : 'bad', device.hasKey ? 'An ML-KEM-768 + ML-DSA-65 key is stored here, locked.' : 'There is no Quantaquill key on this device.', device.hasKey ? '' : device.cli ? 'Make one with quill key new, or bring yours with quill key import.' : 'Make one on the Keys page. It takes a passphrase and a few seconds.');
  const h = wallet?.history, cur = h?.current;
  if (!wallet) { na('key', 'published', 'Key published from this wallet', 15, 'Connect or paste a wallet address to check.'); na('key', 'backup', 'Hash-based backup key on chain', 5, 'Connect or paste a wallet address to check.'); na('key', 'history', 'Key history checks out', 5, 'Connect or paste a wallet address to check.'); na('key', 'guard', 'Quantum Guard on', 5, 'Connect or paste a wallet address to check.'); }
  else {
    if (!cur) add('key', 'published', 'Key published from this wallet', 15, 0, 'bad', 'This wallet has not published a Quantaquill key on QuillBook.', 'Publish your key on the Messages page, 0 ETH. Then people can seal messages to this address and check your signatures.');
    else if (cur.revoked) add('key', 'published', 'Key published from this wallet', 15, 0, 'bad', `Its current key ${cur.id} was revoked, and no newer key was published.`, 'Publish a new key on the Keys page.');
    else if (mineId && cur.id !== mineId) add('key', 'published', 'Key published from this wallet', 15, 5, 'warn', `It published key ${cur.id}, not the key on this device (${mineId}).`, 'Unlock the key you published, or rotate to this one on the Keys page.');
    else add('key', 'published', 'Key published from this wallet', 15, 15, 'ok', `Key ${cur.id} is published and in force${mineId ? ', and it is the key on this device' : ''}.`);
    // 0.24: a hash-based (SLH-DSA) backup key, so the key still checks out if ML-DSA is ever broken
    if (!cur || cur.revoked) na('key', 'backup', 'Hash-based backup key on chain', 5, 'No key in force to back up.');
    else add('key', 'backup', 'Hash-based backup key on chain', 5, cur.backup ? 5 : 0, cur.backup ? 'ok' : 'warn', cur.backup ? `Backup key ${cur.backup.id} (SLH-DSA, FIPS 205) is on chain for key ${cur.id}.` : `Key ${cur.id} has no backup key on chain. It rests on ML-DSA alone.`, cur.backup ? '' : device?.cli ? 'Add one on the Keys page of the site: two 0 ETH records.' : 'Add one on the Keys page: two 0 ETH records, made from your same recovery code.');
    // 0.25: Quantum Guard, so a taken wallet can't swap the key at once; a change waiting that isn't this device's is flagged
    const g = h.guard, p = g?.pending, odd = !!p && !p.cancelled && (p.kind === 'revoke' || (mineId && p.id !== mineId));
    if (!cur || cur.revoked) na('key', 'guard', 'Quantum Guard on', 5, 'No key in force to guard.');
    else if (!g?.on) add('key', 'guard', 'Quantum Guard on', 5, 0, 'warn', `Key changes on this address count at once. If this wallet were ever taken, its key could be swapped right away.`, device?.cli ? 'Turn it on on the Keys page of the site: one 0 ETH record.' : 'Turn on Quantum Guard on the Keys page: one 0 ETH record, signed by your key.');
    else if (odd) add('key', 'guard', 'Quantum Guard on', 5, 2, 'warn', `Guard is on, and ${p.kind === 'key' ? `a new key (${p.id}) that is not the key on this device` : 'a revoke by the wallet alone'} is waiting until ${new Date(p.due).toUTCString().replace('GMT', 'UTC')}.`, 'If you did not make this change, cancel it on the Keys page before the time is up.');
    else add('key', 'guard', 'Quantum Guard on', 5, 5, 'ok', `Guard is on: a new key waits 3 days and must prove itself, and key ${cur.id} can cancel it.${p && !p.cancelled ? ' A change of yours is waiting.' : ''}`);
    if (!h.keys.length) na('key', 'history', 'Key history checks out', 5, 'No key history yet.');
    else {
      const loose = h.keys.filter((k) => k.linked === 'wallet').length, bad = h.invalid;
      const ok = !loose && !bad;
      add('key', 'history', 'Key history checks out', 5, ok ? 5 : 2, ok ? 'ok' : 'warn', ok ? `${h.keys.length} key${h.keys.length === 1 ? '' : 's'}${h.rotations ? `, every change signed by the key before it` : ''}.` : `${loose ? `${loose} key change${loose === 1 ? ' was' : 's were'} made by the wallet alone, not signed by the key before. ` : ''}${bad ? `${bad} record${bad === 1 ? '' : 's'} did not check out.` : ''}`.trim(), ok ? '' : 'Next time, rotate from the Keys page with your current key unlocked, so the old key signs the new one.');
    }
  }
  // ---- device (25)
  if (!device) for (const [id, l, m] of [['secure', 'Secure connection', 5], ['persist', 'Browser keeps your data', 10], ['locked', 'Key locked with a passphrase', 10]]) na('device', id, l, m, 'Not checked.');
  else {
    if (device.cli) { na('device', 'secure', 'Secure connection', 5, 'Checked on the site only.'); na('device', 'persist', 'Browser keeps your data', 10, 'Checked on the site only.'); }
    else add('device', 'secure', 'Secure connection', 5, device.secure ? 5 : 0, device.secure ? 'ok' : 'bad', device.secure ? 'This page runs in a secure context (HTTPS).' : 'This page is not in a secure context.', device.secure ? '' : 'Open quantaquill.com over https.');
    if (device.cli) {} else if (device.persisted === null) na('device', 'persist', 'Browser keeps your data', 10, 'This browser does not say whether it keeps site data.');
    else add('device', 'persist', 'Browser keeps your data', 10, device.persisted ? 10 : 0, device.persisted ? 'ok' : 'warn', device.persisted ? 'The browser will not clear your locked key and data to free up space.' : 'The browser may clear site data, including your locked key, when space runs low.', device.persisted ? '' : 'Press “Keep my data” below, and keep your recovery code somewhere safe.');
    if (!device.hasKey) na('device', 'locked', 'Key locked with a passphrase', 10, 'No key on this device.');
    else add('device', 'locked', 'Key locked with a passphrase', 10, 10, 'ok', device.cli ? 'The key file is scrypt + AES-256-GCM ciphertext, opened in memory with your passphrase.' : 'Stored only as scrypt + AES-256-GCM ciphertext. It is opened in memory when you unlock.');
  }
  const counted = C.filter((c) => c.state !== 'na'), max = counted.reduce((n, c) => n + c.max, 0), got = counted.reduce((n, c) => n + c.got, 0);
  const s = max ? Math.round((100 * got) / max) : 0;
  return { score: s, got, max, partial: !wallet || !device, band: !max ? 'none' : s >= 80 ? 'strong' : s >= 50 ? 'fair' : 'weak', checks: C, fixes: C.filter((c) => c.fix && c.state !== 'ok' && c.state !== 'na') };
}
