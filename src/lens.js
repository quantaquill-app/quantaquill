// 0.34 Quantum Lens: one question across everything you keep in Quantaquill, answered with its sources.
// It searches your Journal notes, your Quantum Memory (remembered things and kept chats) and text files you
// add in this tab (plain text, or sealed .qqf files opened with your key). The search runs in this browser.
// The optional answer is written by the on-device AI and then checked: every sentence must match the source
// it cites, or it is dropped and the sources are shown word for word instead. Nothing is uploaded.
// Pure functions: the app gathers the sources and shows the result.

export const MAX_FILES = 20, MAX_FILE_TEXT = 512 * 1024, PASSAGE = 600, TOP = 4;
export const KINDS = { journal: 'Journal', memory: 'Memory', chat: 'Kept chat', file: 'File' };

const STOP = new Set('a an and are as at be but by can did do does for from had has have how i in is it its me my mine of on or our so that the their them then there these they this to was we were what when where which who why will with you your yours about tell know remember please would could should into than also just very been being am not no yes if out up all any some only own same too more most other such like over under again'.split(' '));
const stem = (w) => (w.length > 4 && w.endsWith('ies') ? w.slice(0, -3) + 'y' : w.length > 4 && /[^s]s$/.test(w) ? w.slice(0, -1) : w);
export const terms = (s) => (String(s ?? '').toLowerCase().match(/[\p{L}\p{N}]+/gu) || []).filter((w) => (w.length > 1 || /\d/.test(w)) && !STOP.has(w)).map(stem);
const nums = (s) => (String(s).match(/\d[\d,.:]*/g) || []).map((n) => n.replace(/[,.:]$/, '').replace(/,/g, ''));
export const sentences = (s) => String(s ?? '').split(/(?<=[.!?])\s+|\n+/).map((x) => x.trim()).filter((x) => x.length > 2);

// Everything Lens may read, as plain documents. `files` are { id, name, text } already opened by the app.
export function gather(data, files = [], use = {}) {
  const on = (k) => use[k] !== false, docs = [];
  if (on('journal')) for (const n of data.notes || []) if ((n.title || '').trim() || (n.body || '').trim()) docs.push({ id: 'n:' + n.id, kind: 'journal', title: n.title || 'Untitled', text: n.body || '', t: n.t || 0, ref: n.id });
  const m = data.memory || {};
  if (on('memory') && (m.facts || []).length) docs.push({ id: 'm:facts', kind: 'memory', title: 'Things you asked the AI to remember', text: m.facts.map((f) => f.text + '.').join('\n'), t: Math.max(...m.facts.map((f) => f.t || 0)) });
  if (on('chat')) for (const c of m.chats || []) docs.push({ id: 'c:' + c.id, kind: 'chat', title: c.title || 'Chat', text: (c.msgs || []).map((x) => `${x.role === 'user' ? 'You' : 'AI'}: ${x.content}`).join('\n'), t: c.t || 0, ref: c.id });
  if (on('file')) for (const f of files) docs.push({ id: 'f:' + f.id, kind: 'file', title: f.name, text: f.text, t: f.t || 0, ref: f.id });
  return docs;
}

// Cut each document into passages of about PASSAGE characters, on sentence ends where possible.
export function passages(docs, size = PASSAGE) {
  const out = [];
  for (const d of docs) {
    const parts = sentences(d.text); let buf = '', n = 0;
    const push = () => { if (buf.trim()) out.push({ doc: d.id, kind: d.kind, title: d.title, ref: d.ref, t: d.t, n: n++, text: buf.trim() }); buf = ''; };
    for (let s of parts) {
      while (s.length > size) { if (buf) push(); buf = s.slice(0, size); push(); s = s.slice(size); }
      if (buf && buf.length + s.length + 1 > size) push();
      buf += (buf ? ' ' : '') + s;
    }
    push();
    if (!parts.length && d.title.trim()) out.push({ doc: d.id, kind: d.kind, title: d.title, ref: d.ref, t: d.t, n: 0, text: d.title.trim() });
  }
  return out;
}

// BM25 over the passages. The title of a passage's document counts as part of it.
export function search(ps, q, k = TOP) {
  const qt = [...new Set(terms(q))];
  if (!qt.length || !ps.length) return [];
  const toks = ps.map((p) => terms(p.title + ' ' + p.text)), N = ps.length, avg = toks.reduce((a, t) => a + t.length, 0) / N || 1;
  const df = new Map(qt.map((w) => [w, toks.filter((t) => t.includes(w)).length]));
  const k1 = 1.4, b = 0.75;
  return ps.map((p, i) => {
    const t = toks[i], len = t.length; let score = 0; const hit = [];
    for (const w of qt) {
      const f = t.filter((x) => x === w).length; if (!f) continue;
      hit.push(w); const idf = Math.log(1 + (N - df.get(w) + 0.5) / (df.get(w) + 0.5));
      score += idf * (f * (k1 + 1)) / (f + k1 * (1 - b + b * len / avg));
    }
    return { ...p, score: +score.toFixed(4), hit };
  }).filter((p) => p.score > 0).sort((x, y) => y.score - x.score || y.hit.length - x.hit.length || y.t - x.t).slice(0, k);
}

export function prompt(q, hits) {
  return `Sources:\n${hits.map((h, i) => `[${i + 1}] (${KINDS[h.kind]} · ${h.title}) ${h.text}`).join('\n')}\n\nQuestion: ${q}`;
}

const words = (s) => terms(s).filter((w) => w.length > 3);
function backed(line, src) {
  const sw = new Set(terms(src)), sn = new Set(nums(src));
  if (nums(line).some((n) => !sn.has(n))) return false;
  const lw = words(line);
  return lw.length > 0 && lw.filter((w) => sw.has(w)).length / lw.length >= 0.6;
}

// Check the AI answer. Each sentence must cite a real source [n] (or [n][m]) and match it in words and numbers.
// If too little survives, the best source sentences are returned word for word, each with its source number.
export function checkAnswer(out, hits, q) {
  const raw = String(out || '').replace(/\*\*/g, '').trim();
  if (/(sources|notes) don.t say/i.test(raw) && raw.length < 80) return { text: "Your sources don't say.", cites: [], ai: true };
  const ss = sentences(raw), keep = [], cites = new Set();
  for (const s of ss) {
    const ns = [...s.matchAll(/\[(\d+)\]/g)].map((m) => +m[1]).filter((n) => n >= 1 && n <= hits.length);
    const line = s.replace(/\s*\[\d+\]/g, '').trim();
    if (!ns.length || !line) continue;
    if (backed(line, ns.map((n) => hits[n - 1].text + ' ' + hits[n - 1].title).join(' '))) { keep.push(`${line.replace(/[.!?;:,]+$/, '')} ${ns.map((n) => `[${n}]`).join('')}.`); ns.forEach((n) => cites.add(n)); }
  }
  if (keep.length && keep.length >= ss.length * 0.6) return { text: keep.join(' '), cites: [...cites].sort((a, b) => a - b), ai: true };
  return { ...quote(hits, q), ai: false, note: ss.length ? 'The AI answer did not match your sources, so it was not used. These are your own words.' : '' };
}

// The source sentences that share the most words with the question, word for word, with their numbers.
export function quote(hits, q, k = 2) {
  const qt = new Set(terms(q));
  const best = hits.flatMap((h, i) => sentences(h.text).map((s) => [terms(s).filter((w) => qt.has(w)).length, s, i + 1])).filter(([n]) => n > 0).sort((a, b) => b[0] - a[0]).slice(0, k);
  if (!best.length) return { text: "Your sources don't say.", cites: [] };
  return { text: best.map(([, s, n]) => `${s.replace(/[.!?;:,]+$/, '')} [${n}].`).join(' '), cites: [...new Set(best.map(([, , n]) => n))].sort((a, b) => a - b) };
}

// Only text files are read. Anything else is skipped, with a reason.
const TXT = new Set(['txt', 'md', 'markdown', 'csv', 'tsv', 'json', 'log', 'xml', 'yml', 'yaml', 'ini', 'toml', 'html', 'htm', 'rtf', 'srt', 'vtt']);
export function isText(name) { return TXT.has((String(name).split('.').pop() || '').toLowerCase()); }
export function fileText(name, bytes) {
  if (!isText(name)) throw new Error('Lens reads text files for now (.txt, .md, .csv, .json …).');
  if (bytes.length > MAX_FILE_TEXT) throw new Error(`Too big for Lens: ${Math.round(bytes.length / 1024)} KB. Up to ${MAX_FILE_TEXT / 1024} KB.`);
  const t = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  if (/\u0000/.test(t.slice(0, 4096))) throw new Error('This does not look like a text file.');
  return /\.html?$/i.test(name) ? t.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').replace(/[ \t]+/g, ' ') : t;
}

// Highlight helper: split a passage into [text, isHit] pieces for the matched words (the app escapes them).
export function marks(text, hit) {
  const hs = new Set(hit), out = []; let last = 0;
  for (const m of String(text).matchAll(/[\p{L}\p{N}]+/gu)) {
    if (!hs.has(stem(m[0].toLowerCase()))) continue;
    if (m.index > last) out.push([text.slice(last, m.index), false]);
    out.push([m[0], true]); last = m.index + m[0].length;
  }
  if (last < text.length) out.push([text.slice(last), false]);
  return out;
}

export const stats = (docs) => Object.fromEntries(Object.keys(KINDS).map((k) => [k, docs.filter((d) => d.kind === k).length]));
