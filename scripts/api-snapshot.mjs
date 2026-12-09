// Quill API snapshot: the read-only Quill MCP tools, run for every address and file on QuillBook, written as
// static JSON under dist/api/. The Pages workflow runs this after the build, every hour, so any agent that can
// GET a web page (an OffRouter Studio agent, a script, a browser) can read QuillBook with no server and no key.
//   node scripts/api-snapshot.mjs [outDir=dist/api]
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as B from '../src/book.js';
import { readCosign } from '../src/cosign.js';
import { readAgreement } from '../src/agreements.js';
import { TOOLS, INSTRUCTIONS } from '../src/mcp.js';

const OUT = process.argv[2] || 'dist/api';
const SITE = 'https://quantaquill.com/api';
const T = Object.fromEntries(TOOLS.map((t) => [t.name.replace(/^quill_/, ''), t]));
const run = async (name, args) => { try { const r = await T[name].run(args); return { text: r.text, data: r.data }; } catch (e) { return { error: String(e?.message || e) }; } };
const put = (p, o) => { const f = join(OUT, p); mkdirSync(join(f, '..'), { recursive: true }); writeFileSync(f, JSON.stringify(o, null, 2) + '\n'); };

const now = new Date().toISOString();
const all = await B.logs([]);
const addrs = new Set(), hashes = new Set();
for (const l of all) {
  if (l.topics[0] === B.TOPIC.key) addrs.add(B.addrOf(l.topics[1]));
  else if (l.topics[0] === B.TOPIC.note) { addrs.add(B.addrOf(l.topics[1])); hashes.add(l.topics[3].slice(2)); }
  else if (l.topics[0] === B.TOPIC.message) {
    addrs.add(B.addrOf(l.topics[2])); // the sender; the "to" side of a co-sign or agreement is a file address, not a person
    const box = B.logBytes(l.data), x = readCosign(box) || readAgreement(box);
    if (x?.hash) hashes.add(x.hash);
  }
}
const status = await run('status', {});
const block = parseInt(await B.rpc('eth_blockNumber', []), 16);
const meta = { snapshot: now, block, note: 'Snapshot of QuillBook, refreshed about every hour. For a live check of anything not listed here, use quantaquill.com.' };

const agents = await run('agent', {});
put('agents.json', { ...meta, agents });
const A = [];
for (const a of [...addrs].sort()) {
  const [key, history, security, vfor, vby] = [await run('key', { address: a }), await run('history', { address: a }), await run('security', { address: a }), await run('vouches', { address: a, direction: 'for' }), await run('vouches', { address: a, direction: 'by' })];
  const lookup = await run('lookup', { query: a });
  const ag = await run('agent', { address: a });
  const agent = ag.data?.agent || null, agent_keys = ag?.data?.agent_keys || [];
  put(`address/${a}.json`, { ...meta, address: a, agent, agent_keys, key, history, security, vouches_for: vfor, vouches_by: vby, lookup });
  A.push({ address: a, agent: agent ? agent.name : null, key: key.data?.current_key?.id || null, summary: key.text || key.error, security: security.data?.score ?? null, get: `${SITE}/address/${a}.json` });
}
const H = [];
for (const h of [...hashes].sort()) {
  const [lookup, cosigners, agreements] = [await run('lookup', { query: h }), await run('cosigners', { sha256: h }), await run('agreements', { sha256: h })];
  put(`file/${h}.json`, { ...meta, sha256: h, lookup, cosigners, agreements });
  H.push({ sha256: h, summary: lookup.text || lookup.error, get: `${SITE}/file/${h}.json` });
}
put('status.json', { ...meta, status });
put('index.json', {
  name: 'Quill API (static)', readOnly: true, about: INSTRUCTIONS, ...meta,
  how: { address: `${SITE}/address/<0x address, lowercase>.json`, file: `${SITE}/file/<sha256, 64 lowercase hex>.json`, status: `${SITE}/status.json`, agents: `${SITE}/agents.json`, receipts: 'Check an agent receipt with the quill_receipt tool (quill mcp) or quill receipt verify: it needs the live chain.', missing: 'A 404 means that address or file has no record on QuillBook at snapshot time.' },
  counts: { addresses: A.length, agents: (agents.data?.agents || []).length, files: H.length, records: all.length },
  addresses: A, files: H,
});
console.log(`api snapshot: ${A.length} addresses, ${(agents.data?.agents || []).length} agents, ${H.length} files, ${all.length} records at block ${block} -> ${OUT}`);
