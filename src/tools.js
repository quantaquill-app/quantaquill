// Working tools behind the info pages: seal lab, envelope inspector, passphrase check,
// live connections, FAQ search + on-device answers, and a device benchmark. All real crypto, all local.
import * as C from './crypto.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const nf = (n) => n.toLocaleString('en-US');
const ms = (t) => (t < 10 ? t.toFixed(1) : Math.round(t)) + ' ms';
const timed = (fn) => { const t = performance.now(); const r = fn(); return [r, performance.now() - t]; };

export function initTools({ ai, getMe, toast }) {
  lab(toast); inspector(getMe); passphrase(); connections(); faq(ai); bench(ai); build();
}

// ---------------- 1. Seal lab (How it works) ----------------
function lab(toast) {
  const st = { alice: null, bob: null, eve: null, env: null, tampered: false };
  const log = (html, cls = '') => { const li = document.createElement('li'); li.className = cls; li.innerHTML = html; $('#lab-log').prepend(li); };
  const who = (k) => (st[k] ? `<b>${k[0].toUpperCase() + k.slice(1)}</b> <span class="mono">${st[k].id}</span>` : '');
  const keys = () => {
    $('#lab-keys').innerHTML = ['alice', 'bob', 'eve'].map((k) => `<div class="lk ${st[k] ? 'on' : ''}"><span>${k === 'eve' ? 'Eve (attacker)' : k[0].toUpperCase() + k.slice(1)}</span><b class="mono">${st[k] ? st[k].id : 'no key yet'}</b></div>`).join('');
    $('#lab-seal').disabled = !(st.alice && st.bob);
  };
  $('#lab-make').onclick = () => {
    for (const k of ['alice', 'bob', 'eve']) { const [id, t] = timed(() => C.identity(C.newSeed())); st[k] = id; log(`Made ${who(k)} in ${ms(t)}: 1,216 B encryption key + 1,952 B signing key`); }
    st.env = null; st.tampered = false; keys(); bar();
  };
  $('#lab-seal').onclick = () => {
    const text = $('#lab-msg').value || 'Hello Bob';
    const [env, t] = timed(() => C.seal(st.alice, [st.bob], { text }, { kind: 'lab' }));
    st.env = env; st.tampered = false; bar();
    log(`Alice sealed ${nf(C.utf8(text).length)} B of text into a ${nf(C.unb64u(env).length)} B envelope in ${ms(t)}`, 'ok');
  };
  $('#lab-tamper').onclick = () => {
    if (!st.env) return toast('Seal something first.');
    const b = C.unb64u(st.env), body = C.inspect(st.env).body.length, i = b.length - 3309 - body + (body >> 1); b[i] ^= 0x01; st.env = C.b64u(b); st.tampered = true; bar();
    log(`Flipped one bit at byte ${nf(i)}, inside the encrypted body`, 'warn');
  };
  const tryOpen = (k) => {
    if (!st.env) return toast('Seal something first.');
    try { const [o, t] = timed(() => C.open(st[k], st.env)); log(`${who(k)} opened it in ${ms(t)}: “${esc(o.payload.text)}”`, 'ok'); }
    catch (e) { log(`${who(k)} could not open it: ${esc(e.message)}`, 'bad'); }
  };
  $('#lab-bob').onclick = () => tryOpen('bob');
  $('#lab-eve').onclick = () => tryOpen('eve');
  function bar() {
    const el = $('#lab-bar');
    if (!st.env) { el.innerHTML = '<p class="empty">Make keys, then seal a message to see its real bytes.</p>'; return; }
    const e = C.inspect(st.env), total = e.size;
    const parts = [['Header + sender key', 7 + e.header.length, 's-h'], ['Slot for Bob', e.slots[0].length, 's-k'], ['Body', e.body.length, 's-b'], ['Signature', 3309, 's-s']];
    el.innerHTML = `<div class="bar-env live">${parts.map(([n, l, c]) => `<div class="seg ${c}" style="flex:${l}"><b>${n}</b><span>${nf(l)} B</span></div>`).join('')}</div>
      <div class="lab-meta mono">${nf(total)} bytes · signature ${e.signed ? '<b class="good">valid</b>' : '<b class="bad">INVALID</b>'}${st.tampered ? ' · tampered' : ''}</div>
      <pre class="lab-hex">${C.hex(e.body.subarray(0, 96))}…</pre>`;
  }
  keys(); bar();
}

// ---------------- 2. Envelope inspector (Security) ----------------
function inspector(getMe) {
  const run = () => {
    const v = $('#ins-in').value.trim(), out = $('#ins-out');
    if (!v) { out.innerHTML = ''; return; }
    const i = v.indexOf('#e='); const env = i >= 0 ? v.slice(i + 3) : v;
    let e; try { e = C.inspect(env); } catch { out.innerHTML = '<p class="bad">This is not a sealed envelope, or it was cut off.</p>'; return; }
    const me = getMe(); let mine = 'Unlock your key to check';
    if (me) { try { C.open(me, env); mine = '<b class="good">Yes, your key opens it</b>'; } catch (err) { mine = /altered/.test(err.message) ? '<b class="bad">Altered</b>' : 'No, it was sealed to other keys'; } }
    out.innerHTML = `<div class="kv">
      <span>Signature</span><span>${e.signed ? '<b class="good">ML-DSA-65 valid</b>' : '<b class="bad">INVALID: changed after sealing</b>'}</span>
      <span>Signed by</span><span class="mono">${C.signerId(e.fromPk)}</span>
      <span>Kind</span><span>${esc(e.meta.kind || 'envelope')}</span>
      <span>Sealed</span><span>${new Date(e.meta.t).toUTCString().replace('GMT', 'UTC')}</span>
      ${e.meta.openAt ? `<span>Opens</span><span>${new Date(e.meta.openAt).toUTCString().replace('GMT', 'UTC')}</span>` : ''}
      <span>Recipients</span><span>${e.meta.n}</span>
      <span>Size</span><span>${nf(e.size)} bytes</span>
      <span>For you?</span><span>${mine}</span></div>
      <p class="fine">Checked on this device. The content stays sealed; nothing was sent anywhere.</p>`;
  };
  $('#ins-in').addEventListener('input', run);
}

// ---------------- 3. Passphrase check (Security) ----------------
function passphrase() {
  const COMMON = /^(password|qwerty|123456|letmein|iloveyou|admin|welcome)/i;
  $('#pw-in').addEventListener('input', (ev) => {
    const p = ev.target.value, out = $('#pw-out');
    if (!p) { out.innerHTML = ''; return; }
    let pool = 0; if (/[a-z]/.test(p)) pool += 26; if (/[A-Z]/.test(p)) pool += 26; if (/\d/.test(p)) pool += 10; if (/[^a-zA-Z0-9]/.test(p)) pool += 33;
    const words = p.trim().split(/\s+/).length;
    const charBits = p.length * Math.log2(pool || 1) * 0.7;
    // Phrases of real words are judged by word count (about 13 bits per word from a big list), not by letters.
    let bits = words >= 3 && /^[a-z\s]+$/i.test(p.trim()) ? Math.min(charBits, words * 12.9) : charBits;
    if (COMMON.test(p) || /(.)\1{3,}/.test(p)) bits = Math.min(bits, 20);
    const rate = 1e7; // assumption: an attacker making 10 million scrypt guesses per second
    const secs = Math.pow(2, bits) / 2 / rate;
    const t = secs < 1 ? 'under a second' : secs < 3600 ? Math.round(secs / 60) + ' minutes' : secs < 86400 * 365 ? Math.round(secs / 86400) + ' days' : secs < 1e12 * 31536000 ? nf(Math.round(secs / 31536000)) + ' years' : 'longer than the age of the universe';
    const lvl = bits < 40 ? 'bad' : bits < 60 ? 'warn' : 'good';
    out.innerHTML = `<div class="meter"><i class="${lvl}" style="width:${Math.min(100, bits / 90 * 100)}%"></i></div>
      <p><b class="${lvl}">${lvl === 'bad' ? 'Weak' : lvl === 'warn' ? 'Okay' : 'Strong'}</b> · about ${Math.round(bits)} bits · time to guess: <b>${t}</b></p>
      <p class="fine">Rough estimate, assuming 10 million guesses per second against Quantaquill’s scrypt lock. Four or more random words is a good habit. Nothing you type here is stored.</p>`;
  });
}

// ---------------- 4. Live connections (Security) ----------------
function connections() {
  const hosts = new Map();
  const render = () => {
    const rows = [...hosts.entries()].sort((a, b) => b[1].n - a[1].n);
    $('#con-list').innerHTML = rows.map(([h, v]) => `<tr><td class="mono">${esc(h)}</td><td>${h === location.host ? 'this site (page files)' : /hf\.co|huggingface/.test(h) ? 'AI model download' : 'other'}</td><td class="mono">${v.n}</td><td class="mono">${(v.b / 1024).toFixed(0)} KB</td></tr>`).join('') || '<tr><td colspan="4">No requests yet.</td></tr>';
    $('#con-sum').textContent = `${rows.reduce((a, [, v]) => a + v.n, 0)} requests to ${rows.length} host${rows.length === 1 ? '' : 's'} since this page opened. None of them carry your notes, messages or keys.`;
  };
  try {
    new PerformanceObserver((l) => { for (const r of l.getEntries()) { let h; try { h = new URL(r.name).host; } catch { continue; } const v = hosts.get(h) || { n: 0, b: 0 }; v.n++; v.b += r.transferSize || r.encodedBodySize || 0; hosts.set(h, v); } render(); }).observe({ type: 'resource', buffered: true });
  } catch { /* old browser */ }
  if (!hosts.has(location.host)) hosts.set(location.host, { n: 1, b: 0 });
  render();
}

// ---------------- 5. FAQ search + ask the on-device AI ----------------
function faq(ai) {
  const items = [...document.querySelectorAll('.faq details')];
  $('#faq-q').addEventListener('input', (e) => {
    const q = e.target.value.toLowerCase().trim(); let n = 0;
    for (const d of items) { const hit = !q || d.textContent.toLowerCase().includes(q); d.classList.toggle('hide', !hit); if (hit) n++; if (q && hit) d.open = true; }
    $('#faq-n').textContent = q ? `${n} matching question${n === 1 ? '' : 's'}` : '';
  });
  const words = (x) => new Set((x.toLowerCase().match(/[a-z0-9]{4,}/g) || []).filter((w) => !['what','does','this','that','with','have','from','your','will','when','which','there','about','lattice','quantaquill'].includes(w)));
  $('#faq-ask').onclick = async () => {
    const q = $('#faq-q').value.trim(); const out = $('#faq-ai'); out.dataset.done = '';
    if (!q) { out.textContent = 'Type a question first.'; out.dataset.done = '1'; return; }
    // 1. find the closest question (plain word overlap), and show its real answer word for word
    const qw = words(q);
    const ranked = items.map((d) => { const s2 = words(d.textContent), sw = words(d.querySelector('summary').textContent); let sc = 0; qw.forEach((w) => { if (sw.has(w)) sc += 2; else if (s2.has(w)) sc += 1; }); return [sc, d]; }).sort((x, y) => y[0] - x[0]);
    if (!ranked[0][0]) { out.textContent = 'No answer in the FAQ matches that. Try different words.'; out.dataset.done = '1'; return; }
    const d = ranked[0][1], Q = d.querySelector('summary').textContent, A = d.querySelector('p').textContent;
    out.innerHTML = `<b>${esc(Q)}</b>\n${esc(A)}\n<span class="mono fine" id="faq-short">The on-device AI is writing a one-line answer…</span>`;
    items.forEach((x) => { x.open = x === d; });
    // 2. the on-device AI gives a one-line answer, only from that FAQ entry; kept only if it agrees with it
    try {
      const raw = await ai('ask', `Notes:\nQ: ${Q}\nA: ${A}\n\nQuestion: ${q}\nAnswer in one short sentence.`, null, 60);
      const pol = (t) => (/^\s*no\b/i.test(t) ? 'no' : /^\s*yes\b/i.test(t) ? 'yes' : '');
      const src = words(A + ' ' + Q), lw = [...words(raw)], hit = lw.filter((w) => src.has(w)).length;
      const agree = (!pol(A) || !pol(raw) || pol(A) === pol(raw)) && lw.length && hit / lw.length >= 0.6 && !(/\byes\b/i.test(raw) && pol(A) === 'no') && !(/\bno\b/i.test(raw.slice(0, 12)) && pol(A) === 'yes');
      $('#faq-short').innerHTML = agree ? `On-device AI, in short: <b>${esc(raw)}</b>` : 'The AI’s one-line answer did not match the FAQ, so only the FAQ answer is shown.';
    } catch (err) { $('#faq-short').textContent = 'AI unavailable here: ' + err.message; }
    out.dataset.done = '1';
  };
}

// ---------------- 6. Benchmark ----------------
function bench(ai) {
  const row = (k, v, note = '') => `<tr><td>${k}</td><td class="mono">${v}</td><td>${note}</td></tr>`;
  $('#bench-run').onclick = async () => {
    const b = $('#bench-run'); b.disabled = true; b.textContent = 'Running…'; const out = $('#bench-out'); out.innerHTML = '';
    const add = (h) => { out.insertAdjacentHTML('beforeend', h); };
    await new Promise((r) => setTimeout(r, 30));
    const N = 10; let A, B2, env;
    const [, tk] = timed(() => { for (let i = 0; i < N; i++) A = C.identity(C.newSeed()); }); B2 = C.identity(C.newSeed());
    add(row('Make a key', ms(tk / N), 'X-Wing + ML-DSA-65 key pairs'));
    await new Promise((r) => setTimeout(r, 0));
    const [, ts] = timed(() => { for (let i = 0; i < N; i++) env = C.seal(A, [B2], { text: 'benchmark message' }); });
    add(row('Seal a message', ms(ts / N), 'encrypt + wrap + sign'));
    await new Promise((r) => setTimeout(r, 0));
    const [, to] = timed(() => { for (let i = 0; i < N; i++) C.open(B2, env); });
    add(row('Open a message', ms(to / N), 'verify + unwrap + decrypt'));
    const t0 = performance.now(); await scryptAsync(C.utf8('bench'), C.rand(16), { N: 2 ** 17, r: 8, p: 1, dkLen: 32 }); const tsc = performance.now() - t0;
    add(row('Passphrase lock', ms(tsc), 'one scrypt guess on your device'));
    let gpu = 'not available', model = 'Qwen2.5 0.5B on CPU';
    try { const a = navigator.gpu && await navigator.gpu.requestAdapter(); if (a) { const f16 = a.features.has('shader-f16'); gpu = 'WebGPU' + (f16 ? ' with 16-bit floats' : ''); model = f16 ? 'Qwen2.5 1.5B on GPU' : 'Qwen2.5 0.5B on GPU'; } } catch { /* none */ }
    add(row('Graphics', gpu, `you would get <b>${model}</b>`));
    add(row('CPU threads', navigator.hardwareConcurrency || '?', ''));
    try { const s = await navigator.storage.estimate(); add(row('Free browser storage', (((s.quota || 0) - (s.usage || 0)) / 1e9).toFixed(1) + ' GB', 'the AI needs about 0.5 to 1.3 GB')); } catch { /* none */ }
    b.disabled = false; b.textContent = 'Run again';
  };
  $('#bench-ai').onclick = async () => {
    const b = $('#bench-ai'), out = $('#bench-ai-out'); b.disabled = true; out.textContent = 'Loading the model (first time downloads it)…';
    try {
      await ai('title', 'warm up', null, 4);
      let n = 0; const t0 = performance.now();
      await ai('summarize', 'Call the bank on Monday about the fee. Book a restaurant for the birthday on the 12th. Finish the slides for the team review on Friday.', () => { n++; }, 80);
      const s = (performance.now() - t0) / 1000;
      out.innerHTML = `<b>${(n / s).toFixed(1)} tokens per second</b> on this device (${n} tokens in ${s.toFixed(1)} s). Above 8 feels quick; below 3 feels slow.`;
    } catch (e) { out.textContent = 'The AI could not run here: ' + e.message; }
    b.disabled = false;
  };
}

// ---------------- 7. This build: hash the code that is actually running ----------------
async function build() {
  const el = $('#build-list'); if (!el) return;
  try {
    const m = await (await fetch('build.json', { cache: 'no-store' })).json();
    const hx = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
    const rows = [];
    for (const f of ['app.js', 'worker.js', 'index.html', 'style.css']) {
      const want = m.files[f]; let got = '';
      try { got = hx(await crypto.subtle.digest('SHA-256', await (await fetch(f, { cache: 'no-store' })).arrayBuffer())); } catch { got = ''; }
      rows.push(`<tr><td class="mono">${f}</td><td class="mono hash">${want ? want.slice(0, 16) + '…' + want.slice(-8) : 'missing'}</td><td>${got && got === want ? '<b class="good">matches</b>' : '<b class="bad">different</b>'}</td></tr>`);
    }
    el.innerHTML = rows.join('');
    $('#build-ver').textContent = `${m.name} v${m.version} · ${Object.keys(m.files).length} files in the manifest`;
  } catch { el.innerHTML = '<tr><td colspan="3">No build manifest found. This copy was not built with npm run build.</td></tr>'; }
}
