// Quantum Relay (0.32): other projects build an AI agent on Quantaquill, with no code and no server of their own.
//
// 1. Build. The owner fills in a form: name, instructions, AI model, which read-only Quill tools it may use, and limits.
//    The owner's own ML-DSA-65 key signs the config, in the browser:
//      quantaquill.relay-config/v1\nchain:4663\nowner:<address>\nagent:<relay id>\n || SHA3-256(config JSON)
//    The relay checks it against the key the owner's address has published on QuillBook, and shows the signed config
//    on the agent's public page, so anyone can see the exact instructions and tools, and that the owner set them.
// 2. Agent key. The relay makes a fresh Agent Key for the agent (0.28) and signs its own proof. The owner's key signs it
//    over in one 0 ETH QuillBook record from their wallet: prepare, simulate, then the owner signs. The agent counts as
//    live only once that record is on chain. It expires, and the owner can revoke it at any time (0.28).
// 3. Run. The agent answers at relay.quantaquill.com/a/<id> (chat page) and /a/<id>/v1/chat/completions (OpenAI style).
//    Every answer comes with a receipt signed by the agent key (ML-DSA-65), which anyone checks on the Agent page.
// What the relay can see: the questions and answers pass through it and the AI provider. It is not private. The owner's
// own key and wallet never leave the owner's device; the relay holds only the agent key, which is limited, expires
// and can be revoked.
import { ml_dsa65 as dsa } from '@noble/post-quantum/ml-dsa.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import * as B from './book.js';
import * as G from './agent.js';
import { b64u, unb64u } from './crypto.js';

const te = new TextEncoder();
const hx = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const clean = (s) => String(s ?? '').replace(/[\u0000-\u0008\u000b-\u001f\u007f​-‏‪-‮⁦-⁩]/g, '').trim();
const bytes = (s) => te.encode(s).length;

export const RELAY = 'https://quantum-relay.quantaquillapp.workers.dev'; // later: relay.quantaquill.com
export const CONFIG_FORMAT = 'quill-relay-config/1';
export const LIMIT = { name: 60, about: 280, instructions: 4000, model: 100, perDay: 5000, maxTokens: 4000 };
// The read-only Quill tools an agent may be given (the same ones as Quill MCP, 0.26). None can sign or send.
export const TOOLS = ['quill_lookup', 'quill_key', 'quill_history', 'quill_security', 'quill_notary', 'quill_cosigners', 'quill_agreements', 'quill_vouches', 'quill_timeseal', 'quill_status'];
// AI providers with an OpenAI-style chat API. The project brings its own API key.
export const PROVIDERS = {
  openai: { name: 'OpenAI', base: 'https://api.openai.com/v1' },
  openrouter: { name: 'OpenRouter', base: 'https://openrouter.ai/api/v1' },
  groq: { name: 'Groq', base: 'https://api.groq.com/openai/v1' },
  together: { name: 'Together', base: 'https://api.together.xyz/v1' },
  mistral: { name: 'Mistral', base: 'https://api.mistral.ai/v1' },
};
export const isId = (s) => /^r[0-9a-f]{20}$/.test(String(s));
export const newId = () => 'r' + hx(crypto.getRandomValues(new Uint8Array(10)));

// ---------- config (pure) ----------
export function normConfig(c = {}) {
  const name = clean(c.name).replace(/\s+/g, ' '), about = clean(c.about), instructions = String(c.instructions ?? '').replace(/\r\n/g, '\n').trim();
  const model = clean(c.model), provider = clean(c.provider);
  if (!name) throw new Error('Give the agent a name.');
  if (bytes(name) > LIMIT.name) throw new Error(`A name is up to ${LIMIT.name} bytes.`);
  if (bytes(about) > LIMIT.about) throw new Error(`What it does is up to ${LIMIT.about} bytes.`);
  if (!instructions) throw new Error('Write the instructions: what the agent does and how it answers.');
  if (bytes(instructions) > LIMIT.instructions) throw new Error(`Instructions are up to ${LIMIT.instructions} bytes. These are ${bytes(instructions)}.`);
  if (!PROVIDERS[provider]) throw new Error('Choose an AI provider.');
  if (!model || bytes(model) > LIMIT.model || !/^[\w.:/@+-]+$/.test(model)) throw new Error('Give the model name exactly as the provider writes it, for example gpt-4o-mini.');
  const tools = [...new Set((Array.isArray(c.tools) ? c.tools : []).map(String))].filter((t) => TOOLS.includes(t)).sort((a, b) => TOOLS.indexOf(a) - TOOLS.indexOf(b));
  const perDay = Number(c.perDay ?? 100), maxTokens = Number(c.maxTokens ?? 800), days = Number(c.days ?? 30);
  if (!Number.isInteger(perDay) || perDay < 1 || perDay > LIMIT.perDay) throw new Error(`Answers per day: 1 to ${LIMIT.perDay}.`);
  if (!Number.isInteger(maxTokens) || maxTokens < 50 || maxTokens > LIMIT.maxTokens) throw new Error(`Longest answer: 50 to ${LIMIT.maxTokens} tokens.`);
  if (![7, 30, 90, 365].includes(days)) throw new Error('The agent key lasts 7, 30, 90 or 365 days.');
  return { v: CONFIG_FORMAT, name, about, instructions, provider, model, tools, perDay, maxTokens, days, listed: c.listed !== false };
}
// The exact bytes that are hashed and signed: keys in a fixed order.
export const configJson = (c) => { const n = normConfig(c); return te.encode(JSON.stringify({ v: n.v, name: n.name, about: n.about, instructions: n.instructions, provider: n.provider, model: n.model, tools: n.tools, perDay: n.perDay, maxTokens: n.maxTokens, days: n.days, listed: n.listed })); };
export const configHash = (c) => hx(sha3_256(configJson(c)));
const cmsg = (owner, id, c) => cat(te.encode(`quantaquill.relay-config/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\nagent:${id}\n`), sha3_256(configJson(c)));
export function signConfig(me, owner, id, config) {
  if (!me?.sigSk) throw new Error('Unlock your Quantaquill key first.');
  if (!B.isAddr(owner)) throw new Error('The owner is a full 0x address.');
  if (!isId(id)) throw new Error('That is not a relay agent id.');
  return b64u(dsa.sign(cmsg(owner, id, config), me.sigSk));
}
// Checks a config signature against a key history (from B.historyOf): it must be the key in force now.
export function checkConfig(hist, owner, id, config, sig) {
  const cur = hist?.current;
  if (!cur || cur.revoked) return { ok: false, why: `${B.short(owner)} has no Quantaquill key in force. Publish your key on the Keys page first.` };
  let s; try { s = unb64u(String(sig)); } catch { return { ok: false, why: 'The config signature is damaged.' }; }
  let good = false; try { good = dsa.verify(s, cmsg(owner, id, config), cur.sigPk); } catch { good = false; }
  return good ? { ok: true, keyId: cur.id } : { ok: false, why: `The config is not signed by ${B.short(owner)}'s key in force (${cur.id}).` };
}

// ---------- the agent key record (browser side) ----------
// The relay sends back the agent key's public parts, its expiry and its own proof signature. The owner's key signs the
// same message, and the record is the same as an Agent Key record from the Agent page (QQI1 kind 0x02).
const u32 = (n) => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const kmsg = (owner, exp, h) => cat(te.encode(`quantaquill.agent-key/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\nexpires:${exp}\n`), h);
export function hostedKeyPayload(me, owner, k) {
  const sigPk = unb64u(k.sigPk), hashPk = unb64u(k.hashPk), pop = unb64u(k.pop), exp = k.expires;
  if (sigPk.length !== 1952 || hashPk.length !== 32 || pop.length !== 3309) throw new Error('The relay sent a damaged agent key.');
  if (!Number.isInteger(exp) || exp * 1000 <= Date.now() || exp * 1000 > Date.now() + G.AK_MAX_DAYS * 86400000) throw new Error('The relay sent a wrong expiry.');
  const m = kmsg(owner, exp, G.akHash(sigPk, hashPk));
  if (!dsa.verify(pop, m, sigPk)) throw new Error('The relay\'s proof for the agent key does not check out.');
  if (G.agentKeyId(sigPk, hashPk) !== k.id) throw new Error('The agent key id does not match its key.');
  return cat(te.encode('QQI1'), Uint8Array.of(2), u32(exp), sigPk, hashPk, dsa.sign(m, me.sigSk), pop);
}
export async function prepareHostedKey(me, owner, k, opts = {}) {
  const cur = await B.keyOf(owner, opts.f);
  if (!cur || cur.id !== me.id || cur.revoked) throw new Error(`${B.short(owner)} must be the address that published your key ${me.id}.`);
  return { ...(await B.prepare(B.callSend(G.REGISTRY, hostedKeyPayload(me, owner, k)), { ...opts, from: owner })), owner };
}

// ---------- client ----------
export function client(base = RELAY, f = fetch) {
  const url = (p) => base.replace(/\/+$/, '') + p;
  const go = async (p, opt = {}) => {
    let r; try { r = await f(url(p), { ...opt, headers: { 'content-type': 'application/json', ...(opt.headers || {}) } }); }
    catch { throw new Error('The relay server cannot be reached. It is not live yet, or your connection is down.'); }
    let j = null; try { j = await r.json(); } catch { j = null; }
    if (!r.ok) throw new Error(j?.error?.message || j?.error || `The relay answered ${r.status}.`);
    return j;
  };
  return {
    base,
    health: () => go('/v1/health'),
    create: (body) => go('/v1/agents', { method: 'POST', body: JSON.stringify(body) }),
    activate: (id, tx) => go(`/v1/agents/${id}/activate`, { method: 'POST', body: JSON.stringify({ tx }) }),
    agent: (id) => go(`/v1/agents/${id}`),
    receipts: (id) => go(`/v1/agents/${id}/receipts`),
    list: () => go('/v1/agents'),
    mine: (owner) => go(`/v1/agents?owner=${owner.toLowerCase()}`),
    // owner actions (pause, resume, new key for the AI provider) are signed with the owner's key
    act: (id, body) => go(`/v1/agents/${id}/owner`, { method: 'POST', body: JSON.stringify(body) }),
    chat: (id, messages) => go(`/a/${id}/v1/chat/completions`, { method: 'POST', body: JSON.stringify({ messages }) }),
  };
}
// Owner actions: "pause", "resume", "delete". Signed with the owner's key, with the time, so they cannot be replayed later.
const amsg = (owner, id, action, t) => te.encode(`quantaquill.relay-owner/v1\nchain:${B.CHAIN.id}\nowner:${owner.toLowerCase()}\nagent:${id}\naction:${action}\nt:${t}\n`);
export const ACTIONS = ['pause', 'resume', 'delete'];
export function signAction(me, owner, id, action, t = Date.now()) {
  if (!ACTIONS.includes(action)) throw new Error('Unknown action.');
  return { action, t, sig: b64u(dsa.sign(amsg(owner, id, action, t), me.sigSk)) };
}
export function checkAction(hist, owner, id, { action, t, sig } = {}, now = Date.now()) {
  if (!ACTIONS.includes(action) || !Number.isSafeInteger(t) || Math.abs(now - t) > 10 * 60000) return false;
  const cur = hist?.current; if (!cur || cur.revoked) return false;
  try { return dsa.verify(unb64u(String(sig)), amsg(owner, id, action, t), cur.sigPk); } catch { return false; }
}
