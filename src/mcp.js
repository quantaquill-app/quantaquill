// Quill MCP (0.26): Quantaquill for AI assistants, read-only. A Model Context Protocol server over stdio, built into
// the CLI: `quill mcp`. An assistant that speaks MCP can look up an address's quantum-safe key and its history,
// score how quantum-safe a wallet is, and check notary records, co-signers, agreements, vouches and seals. Since 0.27 it
// also reads the agent registry and checks agent receipts (Quantum Agent).
//
// Read-only by design: this file never loads a key, never asks for a passphrase, never signs and never sends a
// transaction. Every tool only reads the public Robinhood Chain RPC. No dependencies: JSON-RPC 2.0, one message per
// line, as the MCP stdio transport defines it.
import * as B from './book.js';
import * as SE from './security.js';
import * as ST from './status.js';
import * as CS from './cosign.js';
import * as AG from './agreements.js';
import * as V from './vouch.js';
import * as TS from './timeseal.js';
import * as QA from './agent.js';

export const PROTOCOLS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const iso = (t) => (t ? new Date(t).toISOString() : null);
const at = (x) => (x ? { block: x.block, time: iso(x.time), tx: x.tx, explorer: B.txLink(x.tx) } : null);
const addr = (s) => { const a = String(s || '').trim().toLowerCase(); if (!B.isAddr(a)) throw new Error('Give a full 0x address (42 characters).'); return a; };
const hash = (s) => { const h = String(s || '').trim().toLowerCase().replace(/^0x/, ''); if (!/^[0-9a-f]{64}$/.test(h)) throw new Error('Give a SHA-256 hash: 64 characters, 0-9 and a-f.'); return h; };
const LINK = { first: 'first key', linked: 'signed over by the key before it', wallet: 'published by the wallet only, not signed over', same: 'published again' };
const WHY = { cancelled: 'cancelled by the key in force', unproven: 'the new key never proved itself within 3 days', reused: 'an old key cannot come back', busy: 'another change was already waiting' };
const SIGNER = { current: 'current key', earlier: 'earlier key, used before a rotation', revoked: 'signed after the key was revoked' };

// ---------- shapes: plain JSON, no key bytes ----------
function keyView(k) {
  if (!k) return null;
  return { id: k.id, hash_key: k.hashId, published: at(k), link: LINK[k.linked] || k.linked, linked_by: k.linked === 'linked' ? (k.links.dsa && k.links.slh ? 'ML-DSA + backup key' : k.links.slh ? 'backup key (SLH-DSA)' : 'ML-DSA') : null,
    backup_key: k.backup ? { id: k.backup.id, algorithm: 'SLH-DSA', ...at(k.backup) } : null, revoked: k.revoked ? { signed_by_key: !!k.revoked.signed, ...at(k.revoked) } : null };
}
function guardView(g) {
  const p = g.pending;
  return { on: g.on, since: at(g.since), delay_days: g.delay / 864e5,
    waiting: p ? { kind: p.kind === 'key' ? 'new key' : 'revoke by the wallet', key_id: p.id, counts_at: iso(p.due), cancelled: !!p.cancelled, proved_itself: p.kind === 'key' ? !!p.accepted : null, ...at(p) } : null,
    did_not_count: g.blocked.map((x) => ({ kind: x.kind === 'key' ? 'key' : 'revoke', key_id: x.id, reason: WHY[x.why] || x.why, ...at(x) })) };
}
function historyView(h) {
  const cur = h.current && !h.current.revoked ? h.current : null;
  return { address: h.owner, has_key: !!h.keys.length, current_key: cur ? keyView(cur) : null, current_revoked: !!(h.current && h.current.revoked),
    keys: h.keys.map(keyView), quantum_guard: guardView(h.guard), records: h.records, records_that_did_not_check_out: h.invalid, hash_signatures_only: !!h.hashOnly };
}
const note = (n) => ({ kind: n.name, hash: n.hash, by: n.by, legacy: !!n.legacy, ...at(n) });

// ---------- tools ----------
// Each: name, title, description, inputSchema, run(args, f) -> { text, data }.
const S = (props, req = []) => ({ type: 'object', properties: props, required: req, additionalProperties: false });
const A = { type: 'string', description: '0x address, 42 characters', pattern: '^0x[0-9a-fA-F]{40}$' };
const H = { type: 'string', description: 'SHA-256 of the file, 64 hex characters (0x optional)' };
export const TOOLS = [
  { name: 'quill_lookup', title: 'Quantum Lookup', description: 'Look up an address, a file hash or a transaction on QuillBook (Robinhood Chain). For an address: its quantum-safe key, records and message counts. For a hash: every notary or claim record of it. For a transaction: the Quantaquill records in it.',
    inputSchema: S({ query: { type: 'string', description: '0x address, 64-character file hash, or 0x transaction hash' } }, ['query']),
    async run({ query }, f) {
      const r = await B.lookup(String(query || ''), f);
      if (r.type === 'address') {
        const data = { type: 'address', address: r.addr, key: r.key && !r.key.revoked ? keyView(r.key) : null, key_revoked: !!(r.key && r.key.revoked), quantum_guard: r.key ? guardView(r.key.history.guard) : null,
          messages: { received: r.received, sent: r.sent }, cosigned: r.cosigned, receipts_given: r.receiptsGiven, agreements_made: r.agreements, photos_witnessed: r.witnessed, records: r.notes.map(note) };
        const k = data.key;
        return { data, text: `${r.addr}\n${k ? `Key ${k.id} (hash key ${k.hash_key}), published ${k.published.time}${k.backup_key ? `, backup key ${k.backup_key.id}` : ', no backup key'}. Quantum Guard ${data.quantum_guard.on ? 'on' : 'off'}.` : data.key_revoked ? 'Its key was revoked and no newer key was published: do not seal to it.' : 'No Quantaquill key published: it cannot receive Quantum Messages yet.'}\nMessages: ${r.received} received, ${r.sent} sent. Records on QuillBook: ${r.notes.length}.` };
      }
      if (r.type === 'hash') { const data = { type: 'hash', hash: r.hash, records: r.notes.map(note) }; return { data, text: r.notes.length ? `${r.hash} is recorded ${r.notes.length}×: ` + r.notes.map((n) => `${n.name} by ${n.by} at ${iso(n.time)}`).join('; ') : `No record of ${r.hash} on QuillBook.` }; }
      const data = { type: 'transaction', tx: r.tx, from: r.from, block: r.block, time: iso(r.time), records: r.records.map(({ box, ...x }) => ({ ...x, time: iso(x.time) })) };
      return { data, text: `Transaction ${r.tx} from ${r.from}, block ${r.block}: ${r.records.map((x) => x.type).join(', ')}.` };
    } },
  { name: 'quill_key', title: 'Current key of an address', description: 'The quantum-safe key an address has in force right now (the one to seal messages to), its backup key and whether a key change is waiting under Quantum Guard.',
    inputSchema: S({ address: A }, ['address']),
    async run({ address }, f) {
      const h = await B.historyOf(addr(address), f), v = historyView(h), g = v.quantum_guard;
      const data = { address: v.address, current_key: v.current_key, current_revoked: v.current_revoked, quantum_guard: { on: g.on, waiting: g.waiting }, can_receive_messages: !!v.current_key };
      const k = v.current_key;
      return { data, text: k ? `${v.address} has key ${k.id} in force${k.backup_key ? `, backup key ${k.backup_key.id}` : ''}. Quantum Guard ${g.on ? 'on' : 'off'}${g.waiting && !g.waiting.cancelled ? `; a ${g.waiting.kind} is waiting until ${g.waiting.counts_at}` : ''}.` : v.current_revoked ? `${v.address} revoked its key. Nothing should be sealed to it.` : `${v.address} has not published a Quantaquill key.` };
    } },
  { name: 'quill_history', title: 'Key history', description: 'Every key an address published, how each was linked to the one before (ML-DSA, SLH-DSA backup key, or wallet only), revocations, and Quantum Guard: waiting changes and changes that did not count, with the reason.',
    inputSchema: S({ address: A, hash_only: { type: 'boolean', description: 'Count only SLH-DSA (hash-based) links, as if ML-DSA were broken' } }, ['address']),
    async run({ address, hash_only }, f) {
      const v = historyView(await B.historyOf(addr(address), f, { hashOnly: !!hash_only }));
      return { data: v, text: !v.has_key ? `${v.address} has no Quantaquill key.` : `${v.address}: ${v.keys.length} key${v.keys.length > 1 ? 's' : ''}. ` + v.keys.map((k, i) => `${i + 1}. ${k.id}, ${k.link}${k.linked_by ? ` (${k.linked_by})` : ''}${k.revoked ? ', revoked' : ''}`).join('; ') + `. Quantum Guard ${v.quantum_guard.on ? 'on' : 'off'}.` };
    } },
  { name: 'quill_security', title: 'Quantum Security score', description: 'How quantum-safe a wallet is, 0 to 100: is its public key revealed, are funds on a revealed key, is it linked to a quantum-safe key, is a key published with a backup key and Quantum Guard. A checklist, not a guarantee.',
    inputSchema: S({ address: A }, ['address']),
    async run({ address }, f) {
      const w = await SE.walletFacts(addr(address), { f }), r = SE.score({ wallet: w });
      const checks = r.checks.filter((c) => c.group !== 'device').map((c) => ({ check: c.label, group: c.group, state: c.state, points: c.got, max: c.max, detail: c.detail, fix: c.state !== 'ok' && c.state !== 'na' ? c.fix || null : null }));
      const got = checks.reduce((s, c) => s + (c.state === 'na' ? 0 : c.points), 0), max = checks.reduce((s, c) => s + (c.state === 'na' ? 0 : c.max), 0), sc = max ? Math.round((got / max) * 100) : 0;
      const data = { address: w.addr, score: sc, points: got, max_points: max, wallet_key: w.kind, transactions_sent: w.sent, checks, note: 'Device checks are left out: they describe the machine running Quantaquill, not the wallet.' };
      return { data, text: `${w.addr}: ${sc}/100 (${got} of ${max} points, device checks left out). ` + checks.filter((c) => c.state !== 'na').map((c) => `${c.state === 'ok' ? '✓' : '✗'} ${c.check}`).join('; ') + '.' };
    } },
  { name: 'quill_notary', title: 'Check a notary record', description: 'Check that a file (by its SHA-256) is the one recorded in a Quantaquill notary transaction.',
    inputSchema: S({ sha256: H, tx: { type: 'string', description: '0x transaction hash of the notary record', pattern: '^0x[0-9a-fA-F]{64}$' } }, ['sha256', 'tx']),
    async run({ sha256, tx }, f) {
      const h = hash(sha256); if (!/^0x[0-9a-fA-F]{64}$/.test(String(tx || ''))) throw new Error('Give the 0x transaction hash (66 characters).');
      const r = await B.byTx(tx, f); if (!r.ok) throw new Error(r.why);
      const n = r.records.find((x) => x.type === 'note' && x.kind === B.KIND.notary); if (!n) throw new Error('This transaction is not a Quantaquill notary record.');
      const data = { match: n.hash === h, file_hash: h, recorded_hash: n.hash, by: n.by, ...at(n) };
      return { data, text: data.match ? `Match: this exact file was recorded ${iso(n.time)}, block ${n.block}, by ${n.by}.` : `No match. The record is for ${n.hash}, not ${h}.` };
    } },
  { name: 'quill_cosigners', title: 'Co-signers of a file', description: 'Who co-signed a file on QuillBook, each signature checked against the signer\'s key history (ML-DSA-65).',
    inputSchema: S({ sha256: H }, ['sha256']),
    async run({ sha256 }, f) {
      const c = await CS.signers(hash(sha256), f);
      const rows = c.rows.map((r) => ({ by: r.by, valid: !!r.status && r.status !== 'revoked', signer: r.status ? SIGNER[r.status] : 'matches no key this address published', key_id: r.keyId || null, again: !!r.again, ...at(r) }));
      return { data: { file_hash: c.hash, valid_signers: c.valid, signatures: rows }, text: rows.length ? `${c.hash}: co-signed by ${c.valid} valid signer${c.valid === 1 ? '' : 's'}.` : `${c.hash}: no co-signers on QuillBook.` };
    } },
  { name: 'quill_agreements', title: 'Agreements for a file', description: 'Agreements set on QuillBook for a file: who must sign, who has signed, and whether each is complete.',
    inputSchema: S({ sha256: H }, ['sha256']),
    async run({ sha256 }, f) {
      const g = await AG.agreements(hash(sha256), f);
      const list = g.agreements.map((a) => a.valid ? { valid: true, complete: a.complete, signed: a.done, required: a.total, set_by: a.by, key_id: a.keyId, signers: a.required.map((x) => ({ address: x.addr, signed: !!x.cosign, signed_at: x.cosign ? iso(x.cosign.time) : null })), also_signed: a.others.map((r) => r.by), ...at(a) }
        : { valid: false, set_by: a.by, reason: a.creatorStatus === 'revoked' ? 'made after the key was revoked' : 'list changed, or no key of theirs made it', ...at(a) });
      return { data: { file_hash: g.hash, agreements: list }, text: list.length ? `${g.hash}: ` + list.map((a, i) => `${i + 1}. ${a.valid ? (a.complete ? 'complete' : `${a.signed} of ${a.required} signed`) : 'does not check out'}`).join('; ') + '.' : `${g.hash}: no agreement on QuillBook.` };
    } },
  { name: 'quill_vouches', title: 'Vouches', description: 'Signed vouches on QuillBook: for an address (what others say about it), or by an address (what it said about others). Each checked against the writer\'s key history.',
    inputSchema: S({ address: A, direction: { type: 'string', enum: ['for', 'by'], description: '"for" (default): vouches about this address. "by": vouches it wrote.' } }, ['address']),
    async run({ address, direction }, f) {
      const a = addr(address), by = direction === 'by', v = by ? await V.vouchesBy(a, f) : await V.vouchesFor(a, f);
      const rows = v.rows.map((x) => ({ from: x.by, about: x.to, text: x.text, in_force: !!x.valid && !x.withdrawn, withdrawn: x.withdrawn ? iso(x.withdrawn.time) : null, signer: x.status ? SIGNER[x.status] : 'does not check out', key_id: x.keyId || null, ...at(x) }));
      return { data: { address: v.addr, direction: by ? 'by' : 'for', in_force: v.active, vouches: rows }, text: rows.length ? `${v.active} vouch${v.active === 1 ? '' : 'es'} in force ${by ? 'written by' : 'for'} ${v.addr}: ` + rows.filter((r) => r.in_force).map((r) => `"${r.text}" (${by ? 'about ' + r.about : 'by ' + r.from})`).join('; ') : `No vouches ${by ? 'by' : 'for'} ${v.addr}.` };
    } },
  { name: 'quill_timeseal', title: 'Quantum Seal topic', description: 'Every Quantum Seal on a topic: answers sealed until a time, the ones opened, and the tally. Topics match exactly, character for character.',
    inputSchema: S({ topic: { type: 'string', description: 'The exact topic text', maxLength: 120 } }, ['topic']),
    async run({ topic }, f) {
      const r = await TS.sealsFor(String(topic || ''), { f });
      const seals = r.seals.map((x) => ({ mode: x.mode, by: x.by, opens_at: iso(x.opens), opened: x.opened ? { text: x.opened.text, early: !!x.opened.early } : null, counted: !!x.counted, valid: x.mode === 'signed' ? !!x.valid : null, note: x.mode === 'holder' ? 'ZK holder pass not checked here' : null, ...at(x) }));
      return { data: { topic: r.topic, topic_address: r.address, counted: r.counted, opened: r.opened, still_sealed: r.waiting, opened_early: r.early, tally: r.tally, seals }, text: seals.length ? `"${r.topic}": ${r.counted} counted, ${r.opened} opened, ${r.waiting} still sealed. Tally: ${Object.entries(r.tally).map(([k, n]) => `${n}× ${k}`).join(', ') || 'none yet'}.` : `No seals on "${r.topic}".` };
    } },
  { name: 'quill_agent', title: 'Quantum Agent', description: 'The AI agent an address registered on QuillBook (name, link, what it does, the quantum-safe key it signs with, and its agent keys with their expiry and status), or every registered agent when no address is given.',
    inputSchema: S({ address: { ...A, description: '0x address of the agent owner. Leave out to list every registered agent.' } }),
    async run({ address }, f) {
      const view = (a) => ({ address: a.owner, name: a.profile.name, url: a.profile.url || null, about: a.profile.about || null, retired: a.retired ? at(a.retired) : null, key_id: a.key && !a.key.revoked ? a.key.id : null, key_revoked: !!(a.key && a.key.revoked), profile_signed_by: a.signedBy, since: at(a.since), updated: at(a.updated) });
      if (address == null || address === '') {
        const list = (await QA.agents(f)).map(view);
        return { data: { agents: list }, text: list.length ? `${list.length} registered agent${list.length > 1 ? 's' : ''}: ` + list.map((a) => `${a.name} (${a.address})${a.retired ? ', retired' : ''}`).join('; ') + '.' : 'No agents registered on QuillBook yet.' };
      }
      const [g, ks] = await Promise.all([QA.agentOf(addr(address), f), QA.agentKeysOf(addr(address), f)]);
      const keys = ks.map((k) => ({ id: k.id, status: k.status, issued: at(k.since), expires: iso(k.expires), ends: iso(k.end), signed_by: k.signedBy, revoked: k.revoked ? { ...at(k.revoked), from: iso(k.revoked.from) } : null }));
      const kt = keys.length ? ` Agent keys: ${keys.map((k) => `${k.id} ${k.status}${k.status === 'active' ? ` until ${k.ends}` : ''}`).join('; ')}.` : '';
      if (!g) return { data: { address: addr(address), agent: null, agent_keys: keys }, text: `${addr(address)} has no registered agent.${kt}` };
      const v = view(g);
      return { data: { address: v.address, agent: v, agent_keys: keys }, text: `${v.address} is the agent "${v.name}"${v.retired ? ' (retired)' : ''}${v.url ? `, ${v.url}` : ''}. Signs with key ${v.key_id || 'none in force'}.${v.about ? ' ' + v.about : ''}${kt}` };
    } },
  { name: 'quill_receipt', title: 'Check an agent receipt', description: 'Check a Quantaquill agent receipt (quill-receipt/1 JSON): was it signed by a key the agent address published and had in force at that time, or by an agent key it issued that was in force then, and do the question, answer and sources match what was signed. Read-only.',
    inputSchema: S({ receipt: { type: 'string', description: 'The receipt JSON, as text' } }, ['receipt']),
    async run({ receipt }, f) {
      const c = await QA.checkReceipt(typeof receipt === 'string' ? receipt : JSON.stringify(receipt), f);
      const data = { valid: c.ok, reason: QA.why(c), agent: c.agent, agent_name: c.profile ? c.profile.profile.name : null, agent_retired: !!(c.profile && c.profile.retired), time: iso(c.t), time_note: 'the agent\'s own clock',
        key_id: c.keyId, key: c.status, agent_key: c.agentKey ? { id: c.agentKey.id, issued_by: c.agentKey.signedBy, ends: iso(c.agentKey.end) } : null, ml_dsa: c.dsaOk, slh_dsa: c.slhOk, question_matches: c.questionOk, answer_matches: c.answerOk, question: c.question, answer: c.answer, sources: c.sources };
      return { data, text: `${c.ok ? 'Valid' : 'Not valid'}: ${data.reason} Agent ${c.agent}${data.agent_name ? ` ("${data.agent_name}")` : ''}, ${data.time}.` };
    } },
  { name: 'quill_status', title: 'Live chain checks', description: 'Is the Robinhood Chain RPC answering, is the QuillBook contract on chain byte for byte the published source, and is the QUILL token contract there. Checked now.',
    inputSchema: S({}),
    async run(_, f) {
      const rs = await ST.chainChecks({ f });
      return { data: { checked_at: new Date().toISOString(), checks: rs.map((c) => ({ check: c.label, state: c.state, detail: c.detail })) }, text: rs.map((c) => `${c.state === 'ok' ? '✓' : c.state === 'warn' ? '!' : '✗'} ${c.label}: ${c.detail}`).join('\n') };
    } },
];
for (const t of TOOLS) t.annotations = { title: t.title, readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

export const INSTRUCTIONS = 'Quantaquill tools, read-only. They read QuillBook on Robinhood Chain (chain 4663): quantum-safe keys published by addresses, their history and Quantum Guard, notary records, co-signers, agreements, vouches, Quantum Seals, registered AI agents and their signed receipts. Nothing here can sign, send a transaction or touch a key. Times are UTC. A key marked revoked must never be sealed to. To write anything, the person uses quantaquill.com with their own wallet.';

// ---------- JSON-RPC ----------
export function server({ version = '0.0.0', f = fetch } = {}) {
  const ok = (id, result) => ({ jsonrpc: '2.0', id, result }), err = (id, code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
  async function handle(msg) {
    if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return msg && 'id' in msg ? err(msg.id ?? null, -32600, 'Invalid request') : null;
    const { id, method, params = {} } = msg, note = !('id' in msg);
    if (note) return null; // notifications (initialized, cancelled) need no answer
    if (method === 'initialize') {
      const want = params.protocolVersion;
      return ok(id, { protocolVersion: PROTOCOLS.includes(want) ? want : PROTOCOLS[0], capabilities: { tools: { listChanged: false } }, serverInfo: { name: 'quantaquill', title: 'Quantaquill (read-only)', version }, instructions: INSTRUCTIONS });
    }
    if (method === 'ping') return ok(id, {});
    if (method === 'tools/list') return ok(id, { tools: TOOLS.map(({ name, title, description, inputSchema, annotations }) => ({ name, title, description, inputSchema, annotations })) });
    if (method === 'tools/call') {
      const t = TOOLS.find((x) => x.name === params.name);
      if (!t) return err(id, -32602, `Unknown tool: ${params.name}`);
      try { const r = await t.run(params.arguments || {}, f); return ok(id, { content: [{ type: 'text', text: r.text }], structuredContent: r.data, isError: false }); }
      catch (e) { return ok(id, { content: [{ type: 'text', text: e.message || String(e) }], isError: true }); }
    }
    return err(id, -32601, `Method not found: ${method}`);
  }
  return { handle };
}

// stdio: one JSON message per line in, one per line out. Nothing else is ever written to stdout.
export function serveStdio({ version, f = fetch, input = process.stdin, output = process.stdout, log = (s) => process.stderr.write(s + '\n') } = {}) {
  const s = server({ version, f }); let buf = '', busy = 0, ended = false;
  const done = () => { if (ended && !busy) process.exit(0); };
  const send = (m) => { if (m) output.write(JSON.stringify(m) + '\n'); };
  output.on('error', () => process.exit(0)); // the client went away
  input.setEncoding('utf8');
  input.on('data', (chunk) => {
    buf += chunk; let n;
    while ((n = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, n).trim(); buf = buf.slice(n + 1); if (!line) continue;
      let msg; try { msg = JSON.parse(line); } catch { send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); continue; }
      const list = Array.isArray(msg) ? msg : [msg];
      for (const m of list) { busy++; s.handle(m).then(send, (e) => send({ jsonrpc: '2.0', id: m?.id ?? null, error: { code: -32603, message: e.message } })).finally(() => { busy--; done(); }); }
    }
  });
  input.on('end', () => { ended = true; done(); }); // answer what was asked, then stop
  log(`Quantaquill MCP ${version} · read-only · reads ${B.RPC} · no key is loaded`);
  return s;
}
