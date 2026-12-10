// Quantum Relay server (0.32). Runs as a Cloudflare Worker (relay/worker.js); the same code runs in Node for tests.
// Storage is a KV store (get, put, delete, list by prefix). The agent key seed and the project's AI API key are kept
// sealed with AES-256-GCM under RELAY_MASTER, a Cloudflare Secret, never in plain text.
// It reads Robinhood Chain to check every owner signature against the key the owner's address published, and to see
// that the agent key record is on chain and not revoked. It never holds an owner key and never sends a transaction.
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import * as B from './book.js';
import * as G from './agent.js';
import * as R from './relay.js';
import * as C from './crypto.js';
import { TOOLS as MCP_TOOLS } from './mcp.js';
import { b64u, unb64u } from './crypto.js';

const te = new TextEncoder(), td = new TextDecoder();
const u32 = (n) => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const kmsg = (owner, exp, h) => cat(te.encode(`quantaquill.agent-key/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\nexpires:${exp}\n`), h);
const day = (t = Date.now()) => new Date(t).toISOString().slice(0, 10);
const MAX_MSGS = 20, MAX_IN = 16000, ROUNDS = 4, RECHECK = 10 * 60000, NEW_PER_IP = 10;

// The public RPC answers 429 when calls come too fast from a shared server address. Calls to it go one at a time with a
// short gap, a 429 is retried with a longer wait (Retry-After if given), and block headers (which never change) are cached.
export function chainFetch(f = fetch, { gap = 250, tries = 3, wait = 1000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  // No promise is shared between requests: Cloudflare Workers drops a promise made by a request that has ended.
  let last = 0; const blocks = new Map();
  const one = async (url, opt) => {
    const t = Date.now() - last; if (t < gap) await sleep(gap - t);
    for (let i = 0; ; i++) {
      last = Date.now();
      const r = await f(url, opt);
      if (r.status !== 429 || i >= tries - 1) return r;
      const ra = Number(r.headers?.get?.('retry-after')); await sleep(Math.min(20000, ra > 0 ? ra * 1000 : wait * 2 ** i));
    }
  };
  return async (url, opt = {}) => {
    if (String(url) !== B.RPC) return f(url, opt);
    const body = typeof opt.body === 'string' ? opt.body : '';
    const isBlock = body.includes('"eth_getBlockByNumber"') && !body.includes('"latest"');
    if (isBlock && blocks.has(body)) return new Response(blocks.get(body), { status: 200, headers: { 'content-type': 'application/json' } });
    const r = await one(url, opt);
    if (isBlock && r.ok) { const txt = JSON.stringify(await r.json()); if (blocks.size > 500) blocks.clear(); blocks.set(body, txt); return new Response(txt, { status: 200, headers: { 'content-type': 'application/json' } }); }
    return r;
  };
}

// A small index of every QuillBook log, kept in KV. All chain reads of the relay (key history, agent keys, the tools)
// are answered from it, so the relay asks the public RPC for new logs at most once every `fresh` ms, not on every
// request. If a refresh is refused, the last index is used. Block times of indexed logs are kept with them.
const hx = (n) => '0x' + n.toString(16);
const BOOK_L = B.BOOK.toLowerCase();
export function bookIndex(f, kv, { fresh = 15000, clock = () => Date.now() } = {}) {
  let idx = null, at = 0;
  const call = async (method, params) => {
    const r = await f(B.RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    if (!r.ok) throw new Error('The public RPC answered ' + r.status + '. Try again in a minute.');
    const j = await r.json(); if (j.error) throw new Error(j.error.message || 'RPC error'); return j.result;
  };
  async function refresh() {
    if (!idx) { const s = await kv.get('idx:book'); idx = s ? JSON.parse(s) : { to: B.START - 1, logs: [], times: {} }; }
    const head = parseInt(await call('eth_blockNumber', []), 16), seen = new Set(idx.logs.map((l) => l.transactionHash + ':' + l.logIndex));
    let top = idx.to, added = 0;
    for (let a = idx.to + 1; a <= head; a += 9_900_000) {
      const b = a + 9_900_000 - 1 >= head ? 'latest' : hx(a + 9_900_000 - 1);
      for (const l of await call('eth_getLogs', [{ address: B.BOOK, fromBlock: hx(a), toBlock: b, topics: [] }])) {
        if (l.removed) continue; top = Math.max(top, parseInt(l.blockNumber, 16));
        const k = l.transactionHash + ':' + l.logIndex; if (seen.has(k) || idx.logs.some((x) => x.transactionHash + ':' + x.logIndex === k)) continue; seen.add(k); added++;
        idx.logs.push({ address: BOOK_L, blockNumber: l.blockNumber, logIndex: l.logIndex, transactionHash: l.transactionHash, topics: l.topics, data: l.data, removed: false });
        if (!idx.times[l.blockNumber]) idx.times[l.blockNumber] = (await call('eth_getBlockByNumber', [l.blockNumber, false])).timestamp;
      }
      top = Math.max(top, Math.min(head, a + 9_900_000 - 1));
    }
    idx.to = Math.max(idx.to, top); idx.head = head; at = clock();
    if (added) await kv.put('idx:book', JSON.stringify(idx));
  }
  async function ready(force) {
    if (idx && !force && clock() - at < fresh) return;
    try { await refresh(); } catch (e) { if (!idx || !idx.logs || idx.to < B.START) throw e; }
  }
  const match = (l, f2) => {
    const n = parseInt(l.blockNumber, 16), from = f2.fromBlock && f2.fromBlock !== 'earliest' ? parseInt(f2.fromBlock, 16) : 0, to = f2.toBlock && f2.toBlock !== 'latest' ? parseInt(f2.toBlock, 16) : Infinity;
    if (n < from || n > to) return false;
    return (f2.topics || []).every((t, i) => t == null || (Array.isArray(t) ? t.map((x) => x.toLowerCase()).includes(l.topics[i]?.toLowerCase()) : t.toLowerCase() === l.topics[i]?.toLowerCase()));
  };
  const reply = (result) => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result }), { status: 200, headers: { 'content-type': 'application/json' } });
  const fetchLike = async (url, opt = {}) => {
    if (String(url) !== B.RPC || typeof opt.body !== 'string') return f(url, opt);
    let q; try { q = JSON.parse(opt.body); } catch { return f(url, opt); }
    const [p0] = q.params || [];
    if (q.method === 'eth_getLogs' && String(p0?.address || '').toLowerCase() === BOOK_L) { await ready(); return reply(idx.logs.filter((l) => match(l, p0))); }
    if (q.method === 'eth_blockNumber' && idx && clock() - at < fresh) return reply(hx(idx.head || idx.to));
    if (q.method === 'eth_getBlockByNumber' && idx?.times?.[p0]) return reply({ number: p0, timestamp: idx.times[p0] });
    return f(url, opt);
  };
  // Adds the QuillBook logs of one transaction, read from its receipt (one cheap call, no log search).
  async function addTx(hash) {
    if (!/^0x[0-9a-f]{64}$/i.test(String(hash))) return 0;
    if (!idx) { const s = await kv.get('idx:book'); idx = s ? JSON.parse(s) : { to: B.START - 1, logs: [], times: {} }; }
    const rc = await call('eth_getTransactionReceipt', [hash]); if (!rc || rc.status !== '0x1') return 0;
    let added = 0;
    for (const l of rc.logs || []) {
      if (String(l.address).toLowerCase() !== BOOK_L || l.removed) continue;
      const k = l.transactionHash + ':' + l.logIndex; if (idx.logs.some((x) => x.transactionHash + ':' + x.logIndex === k)) continue;
      idx.logs.push({ address: BOOK_L, blockNumber: l.blockNumber, logIndex: l.logIndex, transactionHash: l.transactionHash, topics: l.topics, data: l.data, removed: false }); added++;
      if (!idx.times[l.blockNumber]) idx.times[l.blockNumber] = (await call('eth_getBlockByNumber', [l.blockNumber, false])).timestamp;
    }
    if (added) { idx.logs.sort((x, y) => parseInt(x.blockNumber, 16) - parseInt(y.blockNumber, 16) || parseInt(x.logIndex, 16) - parseInt(y.logIndex, 16)); await kv.put('idx:book', JSON.stringify(idx)); }
    return added;
  }
  return { fetch: fetchLike, ready, addTx, get size() { return idx ? idx.logs.length : 0; }, get to() { return idx ? idx.to : 0; } };
}

export function relayServer({ kv, master, f = fetch, ai = fetch, now = () => Date.now(), version = '0.32.0', origin = '*', fresh = 15000 }) {
  if (!kv) throw new Error('No storage.');
  const book = bookIndex(chainFetch(f), kv, { fresh });
  f = book.fetch;
  const mk = typeof master === 'string' ? unb64u(master) : master;
  if (!mk || mk.length !== 32) throw new Error('RELAY_MASTER must be 32 bytes, base64url.');
  const seal = (id, s) => b64u(C.aeadSeal(mk, typeof s === 'string' ? te.encode(s) : s, te.encode(id)));
  const unseal = (id, s) => C.aeadOpen(mk, unb64u(s), te.encode(id));
  const cors = { 'access-control-allow-origin': origin, 'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-headers': 'content-type, authorization' };
  const json = (x, status = 200, h = {}) => new Response(JSON.stringify(x), { status, headers: { 'content-type': 'application/json; charset=utf-8', ...cors, ...h } });
  const fail = (status, message) => json({ error: { message } }, status);
  const getJ = async (k) => { const s = await kv.get(k); return s ? JSON.parse(s) : null; };
  const putJ = (k, v) => kv.put(k, JSON.stringify(v));
  const list = async (prefix) => { const out = []; let cursor; do { const r = await kv.list({ prefix, cursor }); out.push(...r.keys.map((k) => k.name)); cursor = r.list_complete === false ? r.cursor : null; } while (cursor); return out; };
  const hist = (a) => B.historyOf(a, f);

  // What anyone may see about an agent: never the sealed seed, never the AI key.
  const pub = (a) => ({ id: a.id, owner: a.owner, status: a.status, created: new Date(a.created).toISOString(), config: { ...a.config, instructions: a.config.instructions }, config_sha3: R.configHash(a.config), config_sig: a.configSig, config_key: a.configKeyId,
    agent_key: { id: a.key.id, expires: new Date(a.key.expires * 1000).toISOString(), on_chain: a.status !== 'pending', state: a.keyState || null }, answers: a.answers || 0,
    chat: `/a/${a.id}`, api: `/a/${a.id}/v1/chat/completions` });

  async function create(req) {
    const ip = req.headers.get('cf-connecting-ip') || 'local', ipk = `ip:${ip}:${day(now())}`, n = Number((await kv.get(ipk)) || 0);
    if (n >= NEW_PER_IP) return fail(429, 'Too many new agents from this connection today. Try again tomorrow (UTC).');
    let b; try { b = await req.json(); } catch { return fail(400, 'Send JSON.'); }
    const { id, owner, config, sig, aiKey } = b || {};
    if (!R.isId(id)) return fail(400, 'That is not a relay agent id.');
    if (!B.isAddr(owner || '')) return fail(400, 'The owner is a full 0x address.');
    if (await kv.get('agent:' + id)) return fail(409, 'That agent id is taken. Start again.');
    let cfg; try { cfg = R.normConfig(config); } catch (e) { return fail(400, e.message); }
    if (typeof aiKey !== 'string' || aiKey.length < 8 || aiKey.length > 300) return fail(400, 'Give the API key of your AI provider.');
    const o = owner.toLowerCase();
    let h; try { h = await hist(o); } catch (e) { return fail(502, `The relay could not read Robinhood Chain (${e?.message || e}). Try again in a minute.`); }
    const c = R.checkConfig(h, o, id, cfg, sig);
    if (!c.ok) return fail(403, c.why);
    const ak = G.newAgentKey(), expires = Math.floor(now() / 1000) + cfg.days * 86400;
    const pop = dsa.sign(kmsg(o, expires, G.akHash(ak.sigPk, ak.hashPk)), ak.sigSk);
    const a = { id, owner: o, created: now(), status: 'pending', config: cfg, configSig: sig, configKeyId: c.keyId,
      key: { id: ak.id, hash: Array.from(G.akHash(ak.sigPk, ak.hashPk), (x) => x.toString(16).padStart(2, '0')).join(''), expires }, sk: seal(id + ':sk', ak.sigSk), aiKey: seal(id + ':ai', aiKey), answers: 0 };
    await putJ('agent:' + id, a); await kv.put(`owner:${o}:${id}`, '1'); await kv.put(ipk, String(n + 1));
    return json({ id, agent_key: { id: ak.id, sigPk: b64u(ak.sigPk), hashPk: b64u(ak.hashPk), pop: b64u(pop), expires } }, 201);
  }

  // The agent key record must be on chain, issued by the owner, and active.
  async function keyState(a) {
    const ks = await G.agentKeysOf(a.owner, f), k = ks.find((x) => x.hash === a.key.hash);
    return k ? { status: k.status, end: k.end, tx: k.since.tx, block: k.since.block } : null;
  }
  // A pending agent goes live once its agent key record is seen on chain (from the tx receipt, or the log index).
  async function tryLive(a, tx, force) {
    if (tx) await book.addTx(tx).catch(() => 0);
    let s = await keyState(a).catch(() => null);
    if (!s) { await book.ready(force).catch(() => {}); s = await keyState(a).catch(() => null); }
    if (!s || s.status !== 'active') return s;
    a.status = 'live'; a.keyState = s; a.checked = now(); a.key.expires = Math.floor(Math.min(a.key.expires * 1000, s.end) / 1000);
    await putJ('agent:' + a.id, a);
    return s;
  }
  async function activate(req, id) {
    const a = await getJ('agent:' + id); if (!a) return fail(404, 'No such agent.');
    if (a.status !== 'pending') return json(pub(a));
    let b = null; try { b = await req.json(); } catch { b = null; }
    const s = await tryLive(a, b?.tx, true);
    if (!s) return fail(409, 'The agent key record is not on chain yet. Wait for the transaction, then press again.');
    if (s.status !== 'active') return fail(409, `The agent key is ${s.status}.`);
    return json(pub(a));
  }
  async function ownerAct(req, id) {
    const a = await getJ('agent:' + id); if (!a) return fail(404, 'No such agent.');
    let b; try { b = await req.json(); } catch { return fail(400, 'Send JSON.'); }
    if (!R.checkAction(await hist(a.owner).catch(() => null), a.owner, id, b, now())) return fail(403, 'Not signed by the owner\'s key in force, or the time is off by more than 10 minutes.');
    if (b.action === 'delete') { await kv.delete('agent:' + id); await kv.delete(`owner:${a.owner}:${id}`); return json({ id, deleted: true }); }
    if (a.status === 'pending') return fail(409, 'The agent is not live yet.');
    a.status = b.action === 'pause' ? 'paused' : 'live'; await putJ('agent:' + id, a);
    return json(pub(a));
  }

  // ---- answering ----
  const toolDefs = (names) => MCP_TOOLS.filter((t) => names.includes(t.name)).map((t) => ({ type: 'function', function: { name: t.name, description: t.description, parameters: t.inputSchema } }));
  async function callAI(a, key, messages, tools) {
    const p = R.PROVIDERS[a.config.provider];
    const r = await ai(p.base + '/chat/completions', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + key },
      body: JSON.stringify({ model: a.config.model, messages, max_tokens: a.config.maxTokens, ...(tools.length ? { tools } : {}) }) });
    let j = null; try { j = await r.json(); } catch { j = null; }
    if (!r.ok) throw Object.assign(new Error(`The AI provider answered ${r.status}${j?.error?.message ? ': ' + String(j.error.message).slice(0, 200) : ''}.`), { status: 502 });
    const m = j?.choices?.[0]?.message; if (!m) throw Object.assign(new Error('The AI provider sent no answer.'), { status: 502 });
    return { m, usage: j.usage || null };
  }
  async function chat(req, id) {
    const a = await getJ('agent:' + id); if (!a) return fail(404, 'No such agent.');
    if (a.status === 'pending') await tryLive(a, null, false);
    if (a.status === 'pending') return fail(409, 'This agent is not live yet: its agent key record is not on chain.');
    if (a.status === 'paused') return fail(423, 'The owner paused this agent.');
    const t = now();
    if (t >= a.key.expires * 1000) return fail(410, 'This agent\'s key expired. The owner can build it again with a new key.');
    if (!a.checked || t - a.checked > RECHECK) { // see revokes on chain
      await book.ready(true).catch(() => {});
      const s = await keyState(a).catch(() => undefined);
      if (s !== undefined) { a.keyState = s; a.checked = t; if (!s || s.status !== 'active') { a.status = 'ended'; await putJ('agent:' + id, a); } else await putJ('agent:' + id, a); }
    }
    if (a.status === 'ended') return fail(410, `This agent's key is ${a.keyState?.status || 'no longer on chain'}. It cannot answer.`);
    const dk = `day:${id}:${day(t)}`, used = Number((await kv.get(dk)) || 0);
    if (used >= a.config.perDay) return fail(429, `This agent has given its ${a.config.perDay} answers for today (UTC).`);
    let b; try { b = await req.json(); } catch { return fail(400, 'Send JSON.'); }
    const msgs = Array.isArray(b?.messages) ? b.messages.filter((m) => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string').slice(-MAX_MSGS).map((m) => ({ role: m.role, content: m.content })) : [];
    const last = msgs.filter((m) => m.role === 'user').pop();
    if (!last || !last.content.trim()) return fail(400, 'Send messages, the last from the user.');
    if (te.encode(JSON.stringify(msgs)).length > MAX_IN) return fail(413, `Messages are up to ${MAX_IN} bytes in all.`);
    await kv.put(dk, String(used + 1));
    let key; try { key = td.decode(unseal(id + ':ai', a.aiKey)); } catch { return fail(500, 'The relay cannot open this agent\'s AI key.'); }
    const sys = a.config.instructions + `\n\nYou are "${a.config.name}", an agent on Quantum Relay by Quantaquill. Every answer you give is signed with your agent key by the relay. Do not write a signature line, a sign-off or any key id of your own: the relay adds the real signature. Times are UTC.` + (a.config.tools.length ? ' Your tools only read public records on Robinhood Chain; you cannot sign, send or move anything.' : '');
    const convo = [{ role: 'system', content: sys }, ...msgs], tools = toolDefs(a.config.tools), used_tools = [];
    let out;
    try {
      for (let i = 0; ; i++) {
        const { m } = await callAI(a, key, convo, i < ROUNDS ? tools : []);
        if (!m.tool_calls || !m.tool_calls.length || i >= ROUNDS) { out = typeof m.content === 'string' ? m.content : ''; break; }
        convo.push({ role: 'assistant', content: m.content || null, tool_calls: m.tool_calls });
        for (const c of m.tool_calls.slice(0, 4)) {
          const tool = MCP_TOOLS.find((x) => x.name === c.function?.name && a.config.tools.includes(x.name));
          let text;
          if (!tool) text = 'That tool is not allowed for this agent.';
          else { let args = {}; try { args = JSON.parse(c.function.arguments || '{}'); } catch { args = {}; }
            try { text = (await tool.run(args, f)).text; used_tools.push(`quill:${tool.name} ${JSON.stringify(args)}`.slice(0, 300)); } catch (e) { text = 'Tool error: ' + (e.message || e); } }
          convo.push({ role: 'tool', tool_call_id: c.id, content: String(text).slice(0, 6000) });
        }
      }
    } catch (e) { await kv.put(dk, String(used)); return fail(e.status || 502, e.message || 'The AI provider failed.'); }
    if (!out.trim()) out = '(no answer)';
    out = out.slice(0, 15000);
    const ak = { id: a.key.id, sigSk: unseal(id + ':sk', a.sk) }; // the ML-DSA signing key only, no key generation per answer
    const receipt = G.signReceipt(ak, { agent: a.owner, question: last.content.slice(0, 8000), answer: out, sources: [...new Set(used_tools)].slice(0, 20), t });
    const { question, answer, ...bare } = receipt;
    a.answers = (a.answers || 0) + 1; await putJ('agent:' + id, a);
    await putJ(`rc:${id}:${String(t).padStart(15, '0')}:${Math.random().toString(36).slice(2, 8)}`, bare); // only hashes are kept
    return json({ id: 'chatcmpl-' + receipt.answer_sha3.slice(0, 24), object: 'chat.completion', created: Math.floor(t / 1000), model: a.config.model,
      choices: [{ index: 0, message: { role: 'assistant', content: out }, finish_reason: 'stop' }], quill_receipt: receipt });
  }

  async function receipts(id) {
    if (!(await kv.get('agent:' + id))) return fail(404, 'No such agent.');
    const ks = (await list(`rc:${id}:`)).sort().reverse().slice(0, 50);
    return json({ id, receipts: (await Promise.all(ks.map(getJ))).filter(Boolean) });
  }
  async function agents(url) {
    const owner = url.searchParams.get('owner');
    if (owner) { if (!B.isAddr(owner)) return fail(400, 'That is not a 0x address.'); const ids = (await list(`owner:${owner.toLowerCase()}:`)).map((k) => k.split(':')[2]); return json({ agents: (await Promise.all(ids.map((i) => getJ('agent:' + i)))).filter(Boolean).map(pub) }); }
    const all = (await Promise.all((await list('agent:')).map(getJ))).filter((a) => a && a.config.listed && a.status === 'live');
    return json({ agents: all.sort((x, y) => (y.answers || 0) - (x.answers || 0)).slice(0, 200).map(pub) });
  }

  async function handle(req) {
    const url = new URL(req.url), p = url.pathname.replace(/\/+$/, '') || '/', M = req.method;
    if (M === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    try {
      if (p === '/v1/health' && M === 'GET' && url.searchParams.has('chain')) {
        let chain; try { await book.ready(true); chain = { ok: true, block: book.to, records: book.size }; } catch (e) { chain = { ok: false, error: String(e?.message || e) }; }
        return json({ ok: chain.ok, chain });
      }
      if (p === '/v1/health' && M === 'GET') return json({ ok: true, name: 'Quantum Relay', version, chain: B.CHAIN.id, time: new Date(now()).toISOString() });
      if (p === '/v1/agents' && M === 'POST') return await create(req);
      if (p === '/v1/agents' && M === 'GET') return await agents(url);
      let m = p.match(/^\/v1\/agents\/(r[0-9a-f]{20})(\/activate|\/owner|\/receipts)?$/);
      if (m && !m[2] && M === 'GET') { const a = await getJ('agent:' + m[1]); if (!a) return fail(404, 'No such agent.'); if (a.status === 'pending') await tryLive(a, url.searchParams.get('tx'), false); return json(pub(a)); }
      if (m && m[2] === '/activate' && M === 'POST') return await activate(req, m[1]);
      if (m && m[2] === '/owner' && M === 'POST') return await ownerAct(req, m[1]);
      if (m && m[2] === '/receipts' && M === 'GET') return await receipts(m[1]);
      m = p.match(/^\/a\/(r[0-9a-f]{20})(\/v1\/chat\/completions)?$/);
      if (m && m[2] && M === 'POST') return await chat(req, m[1]);
      if (m && !m[2] && M === 'GET') return Response.redirect(`https://quantaquill.com/relay/agent#${m[1]}`, 302);
      return fail(404, 'Not found.');
    } catch (e) { return fail(500, 'The relay hit an error: ' + (e.message || e)); }
  }
  return { handle };
}
// A Map-backed store with the same calls as Cloudflare KV, for tests and local runs.
export function memoryKV() {
  const m = new Map();
  return { m, get: async (k) => (m.has(k) ? m.get(k) : null), put: async (k, v) => { m.set(k, String(v)); }, delete: async (k) => { m.delete(k); },
    list: async ({ prefix = '' } = {}) => ({ keys: [...m.keys()].filter((k) => k.startsWith(prefix)).sort().map((name) => ({ name })), list_complete: true }) };
}
