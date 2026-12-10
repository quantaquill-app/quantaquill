// 0.33 Quantum Memory: things the on-device AI remembers about you, and the chats you choose to keep.
// It lives inside your data blob, which is sealed with AES-256-GCM under a key derived from your
// Quantaquill key (notesKey) and stored only in this browser. Nothing here is uploaded or put on chain.
// Pure functions: the app calls them and then saves the sealed blob.

export const MAX_FACTS = 200, MAX_FACT = 300, MAX_CHATS = 50, MAX_MSGS = 60, MAX_MSG = 4000;

const uid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
const clean = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();
const STOP = new Set('a an and are as at be but by can did do does for from had has have how i in is it its me my mine of on or our so that the their them then there these they this to was we were what when where which who why will with you your yours about tell know remember please'.split(' '));
const words = (s) => (String(s).toLowerCase().match(/[\p{L}\p{N}]+/gu) || []).filter((w) => w.length > 1 && !STOP.has(w));

export function ensure(data) {
  const m = data.memory && typeof data.memory === 'object' ? data.memory : {};
  data.memory = { on: !!m.on, facts: Array.isArray(m.facts) ? m.facts : [], chats: Array.isArray(m.chats) ? m.chats : [] };
  return data.memory;
}

export function addFact(mem, text, now = Date.now()) {
  const t = clean(text).replace(/[.\s]+$/, '');
  if (!t) throw new Error('Write something to remember.');
  if (t.length > MAX_FACT) throw new Error(`Keep it to ${MAX_FACT} characters.`);
  const same = mem.facts.find((f) => f.text.toLowerCase() === t.toLowerCase());
  if (same) { same.t = now; return same; }
  if (mem.facts.length >= MAX_FACTS) throw new Error(`Memory is full (${MAX_FACTS} things). Forget some first.`);
  const f = { id: uid(), text: t, t: now };
  mem.facts.push(f);
  return f;
}
export const removeFact = (mem, id) => { const n = mem.facts.length; mem.facts = mem.facts.filter((f) => f.id !== id); return mem.facts.length < n; };

// "Remember that my sister is Ana" / "remember: ..." -> "my sister is Ana". Anything else -> null.
export function parseRemember(msg) {
  const m = clean(msg).match(/^(?:please\s+)?remember(?:\s+that|\s*:|\s*,)?\s+(.+)$/i);
  return m && m[1].length > 2 ? m[1] : null;
}

export function upsertChat(mem, id, msgs, now = Date.now()) {
  const kept = msgs.filter((m) => m && (m.role === 'user' || m.role === 'assistant') && clean(m.content))
    .slice(-MAX_MSGS).map((m) => ({ role: m.role, content: String(m.content).slice(0, MAX_MSG) }));
  if (!kept.some((m) => m.role === 'user')) return null;
  const first = clean(kept.find((m) => m.role === 'user').content);
  let c = mem.chats.find((x) => x.id === id);
  if (!c) { c = { id: id || uid(), title: '', t0: now }; mem.chats.push(c); }
  c.title = first.length > 60 ? first.slice(0, 57) + '…' : first;
  c.msgs = kept; c.t = now;
  if (mem.chats.length > MAX_CHATS) mem.chats = [...mem.chats].sort((a, b) => b.t - a.t).slice(0, MAX_CHATS);
  return c;
}
export const removeChat = (mem, id) => { const n = mem.chats.length; mem.chats = mem.chats.filter((c) => c.id !== id); return mem.chats.length < n; };
export const forgetAll = (mem) => { mem.facts = []; mem.chats = []; return mem; };

// The facts that share the most words with the question. Questions about "me" also get the newest ones.
export function recall(mem, q, k = 5) {
  const qw = new Set(words(q));
  const scored = mem.facts.map((f) => [new Set(words(f.text).filter((w) => qw.has(w))).size, f]).filter(([n]) => n > 0)
    .sort((a, b) => b[0] - a[0] || b[1].t - a[1].t).map(([, f]) => f);
  if (/\b(i|me|my|mine|myself)\b/i.test(q)) for (const f of [...mem.facts].sort((a, b) => b.t - a.t)) { if (scored.length >= k) break; if (!scored.includes(f)) scored.push(f); }
  return scored.slice(0, k);
}

export function promptWith(mem, q, k = 5) {
  const got = recall(mem, q, k);
  if (!got.length) return { prompt: q, used: [] };
  return { prompt: `Things the user asked you to remember:\n${got.map((f) => '- ' + f.text).join('\n')}\n\nUse them only if they help answer.\nMessage: ${q}`, used: got };
}

export const stats = (mem) => ({ facts: mem.facts.length, chats: mem.chats.length, msgs: mem.chats.reduce((n, c) => n + (c.msgs?.length || 0), 0) });
