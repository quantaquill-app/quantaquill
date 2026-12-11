import { initMap } from './map.js';
import * as C from './crypto.js';
import * as S from './store.js';
import * as M from './motion.js';
import { initTools } from './tools.js';
import * as Q from './holder.js';
import * as N from './notary.js';
import * as TP from './tips.js';
import * as PS from './pass.js';
import * as QT from './quantum.js';
import * as F from './files.js';
import * as G from './sign.js';
import * as SC from './safecheck.js';
import * as MV from './move.js';
import * as B from './book.js';
import * as MS from './messages.js';
import * as CS from './cosign.js';
import * as AG from './agreements.js';
import * as V from './vouch.js';
import * as W from './witness.js';
import * as R from './release.js';
import * as TS from './timeseal.js';
import * as SE from './security.js';
import * as ST from './status.js';
import * as QA from './agent.js';
import * as RL from './relay.js';
import * as MEM from './memory.js';
import * as LENS from './lens.js';
import { BYTECODE as BOOK_CODE } from './quillbook.js';

const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const nf = (n) => n.toLocaleString('en-US');
const uid = () => C.hex(C.rand(8));
const when = (t) => new Date(t).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }) + ' UTC';
const day = (t) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
const base = () => location.origin + '/';
let toastT;
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove('show'), 2600); }
async function copy(text, msg) {
  try { await navigator.clipboard.writeText(text); }
  catch { const a = document.createElement('textarea'); a.value = text; document.body.append(a); a.select(); document.execCommand('copy'); a.remove(); }
  toast(msg || 'Copied');
}

// ---------------- state ----------------
let me = null;                    // unlocked identity, memory only
let data = { notes: [], rooms: [], contacts: [], capsules: [] };
let lastBlob = null;              // last encrypted blob written, shown in "how this is stored"
let pending = null;               // route to return to after unlock

async function save() {
  if (!me) return;
  lastBlob = C.aeadSeal(me.notesKey, C.utf8(JSON.stringify(data)), C.utf8('data'));
  await S.set('data', C.b64u(lastBlob));
}
async function loadData() {
  // 'data2' only exists if a key rotation stopped between its writes; it is already sealed to the new key
  for (const slot of ['data', 'data2']) {
    const blob = await S.get(slot);
    if (!blob) continue;
    try { lastBlob = C.unb64u(blob); data = { notes: [], rooms: [], contacts: [], capsules: [], ...JSON.parse(C.fromUtf8(C.aeadOpen(me.notesKey, lastBlob, C.utf8('data')))) }; } catch (e) { if (slot === 'data2') throw e; continue; }
    if (slot === 'data2') { await S.set('data', blob); await S.del('data2'); }
    return;
  }
}
const unhex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
function loadOld() { me.old = (data.oldKeys || []).map((k) => C.identity(unhex(k.seed))); }
// try your current key, then earlier ones (0.15), for things sealed before a rotation
function withKeys(fn) {
  let err;
  for (const k of MS.myKeys(me)) { try { return fn(k); } catch (e) { err = e; if (!/not sealed to your key/.test(e.message)) throw e; } }
  throw err;
}
const contactBySig = (pk) => { const id = C.signerId(pk); return data.contacts.find((c) => c.sid === id); };
function addContact(name, cardStr) {
  const p = C.parseCard(cardStr);
  if (me && p.id === me.id) throw new Error('That is your own key card.');
  let c = data.contacts.find((x) => x.id === p.id);
  if (c) { if (name) c.name = name; return c; }
  c = { id: p.id, sid: C.signerId(p.sigPk), name: name || 'Contact ' + p.id.slice(0, 4), card: C.b64u(p.card) };
  data.contacts.push(c);
  return c;
}
const recipient = (c) => C.parseCard(c.card);
const holder = () => !!me && Q.isHolder(data.holder);
function holdBadge() { $('#who').classList.toggle('holder', holder()); $('#who').title = holder() ? 'QUILL holder perks on' : ''; }
// Free limits apply only to new rooms and capsules; nothing already made is touched.
function overLimit(kind) {
  if (holder() || data[kind].length < Q.FREE[kind]) return false;
  toast(`Free keys hold ${Q.FREE[kind]} ${kind}. Hold 1,000,000 QUILL for unlimited. See Keys.`); return true;
}

// ---------------- routing ----------------
const LOCKED_VIEWS = ['notebook', 'rooms', 'capsule', 'vault', 'memory', 'lens'];
let decView = () => {};
const nav = (path) => { if (location.pathname + location.hash !== path) history.pushState(null, '', path); route(); };
function route() {
  const h = location.hash;
  if (h.startsWith('#/')) { history.replaceState(null, '', '/' + h.slice(2)); return route(); } // old #/ links keep working
  if (h.startsWith('#e=')) return show('open', () => renderEnvelope(h.slice(3)));
  if (h.startsWith('#c=')) { $('#c-card').value = h.slice(3); toast('Key card ready to add. Give it a name.'); pending = null; return show('keys'); }
  let v = (location.pathname.match(/^\/(\w+)/) || [])[1] || 'home';
  if (v === 'roadmap') v = 'bench';
  if (v === 'relay') v = { build: 'relay-build', agents: 'relay-agents', directory: 'relay-dir', api: 'relay-api', agent: 'relay-agent' }[location.pathname.split('/')[2]] || 'relay';
  const toHold = v === 'holders'; if (toHold) v = 'keys';
  if (v === 'keys' && h.startsWith('#pass=')) { $('#zk-in').value = location.href; setTimeout(() => { $('#zk-ver').scrollIntoView({ block: 'center' }); $('#zk-check').click(); }, 120); }
  if (v === 'quantum' && h.startsWith('#claim=')) { $('#qv-in').value = location.href; setTimeout(() => { $('#qv-card').scrollIntoView({ block: 'center' }); $('#qv-go').click(); }, 120); }
  if (v === 'notary' && h.startsWith('#tx=')) { $('#nv-tx').value = h.slice(4); setTimeout(() => { $('#nv-card').scrollIntoView({ block: 'start' }); toast('Transaction loaded. Now choose the file to check.'); }, 80); }
  if (v === 'lookup' && h.startsWith('#q=')) { $('#lk-in').value = decodeURIComponent(h.slice(3)); setTimeout(() => lkRun($('#lk-in').value), 60); }
  if (v === 'messages' && h.startsWith('#to=')) $('#ms-to').value = decodeURIComponent(h.slice(4));
  if (!document.querySelector(`[data-view="${v}"]`)) v = 'home';
  if (LOCKED_VIEWS.includes(v) && !me) pending = location.pathname;
  show(v, toHold ? () => { $('[data-nav=holders]').classList.add('on'); $('[data-nav=keys]')?.classList.remove('on'); setTimeout(() => $('#h-card').scrollIntoView({ block: 'start' }), 80); } : null);
}
function show(v, after) {
  $$('.view').forEach((s) => s.classList.toggle('hide', s.dataset.view !== v));
  $$('[data-nav]').forEach((a) => a.classList.toggle('on', a.dataset.nav === v));
  replayTitles($(`[data-view="${v}"]`));
  $('#back').hidden = v === 'home';
  qmap.setHere?.(v); { const l = document.querySelector(`#map [data-leaf="${v}"] b`); $('#here').textContent = l && v !== 'home' ? l.textContent : ''; }
  if (v === 'keys') renderKeys();
  const view = document.querySelector(`[data-view="${v}"]`);
  const gate = view.querySelector('.gate'), area = view.querySelector('.app-area');
  if (gate) { gate.classList.toggle('hide', !!me); area.classList.toggle('hide', !me); }
  if (me && v === 'notebook') renderNotes();
  if (me && v === 'rooms') { renderRooms(); renderTips(); }
  if (me && v === 'capsule') renderCapsules();
  if (v === 'notary') renderNotary();
  if (v === 'quantum') renderQuantum();
  if (me && v === 'vault') renderVault();
  if (me && v === 'memory') renderMemory();
  if (me && v === 'lens') renderLens();
  if (v === 'ai') paiMem();
  if (v === 'sign') renderSign();
  if (v === 'lookup') renderLookup();
  if (v === 'status') renderStatus(); else stopStatus();
  if (me && v === 'messages') renderMessages();
  if (v.startsWith('relay')) renderRelay(v);
  if (v === 'check') setTimeout(() => $('#qs-in').focus({ preventScroll: true }), 50);
  if (after) after();
  decView(view);
  if (v !== 'home' || !location.hash.includes('#how')) window.scrollTo(0, 0);
}
addEventListener('hashchange', route);
addEventListener('popstate', route);
document.addEventListener('click', (e) => {
  const a = e.target.closest('a[href^="/"]');
  if (!a || a.target || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button) return;
  e.preventDefault(); nav(a.getAttribute('href'));
});
// 0.25.1 Quill Map: the menu as a 3D tree (src/map.js)
const qmap = initMap();
let replayTitles = () => {};
document.addEventListener('click', (e) => { const a = e.target.closest('a[href="#how"]'); if (a) { e.preventDefault(); $('#how').scrollIntoView({ behavior: 'smooth' }); } });

// ---------------- hero: live sealing with a throwaway key ----------------
const demoA = C.identity(C.newSeed()), demoB = C.identity(C.newSeed());
let liveT, setPipe = null;
function live() {
  const text = $('#live-in').value || ' ';
  const t0 = performance.now();
  const env = C.seal(demoA, [demoB], { text });
  const ms = performance.now() - t0;
  const bytes = C.unb64u(env);
  const slot = C.inspect(env).slots[0];
  $('#live-out').textContent = C.hex(slot.subarray(0, 300));
  if (setPipe) setPipe(text, slot);
  $('#live-meta').textContent = `${nf(bytes.length)} bytes · sealed in ${ms.toFixed(0)} ms · real ciphertext, made in your browser`;
}
$('#live-in').addEventListener('input', () => { clearTimeout(liveT); liveT = setTimeout(live, 90); });

// ---------------- the attack illustration ----------------
function laneFill() {
  const text = $('#live-in').value || 'Meet me at nine.';
  laneNewReal();
  const k = C.rand(32);
  $('#lane-old .cipher').textContent = C.hex(C.concat(C.rand(32), C.aeadSeal(k, C.utf8(text.repeat(8))))).slice(0, 660);
  return text;
}
let attacking = false;
$('#attack-run').addEventListener('click', async () => {
  if (attacking) return; attacking = true; $('#attack-run').disabled = true;
  const text = laneFill();
  const old = $('#lane-old'), neu = $('#lane-new');
  old.classList.remove('broken'); neu.classList.remove('held');
  const vo = old.querySelector('.verdict'), vn = neu.querySelector('.verdict');
  const steps = ['Recording traffic', 'Running Shor on the key exchange', 'Private key recovered', 'Decrypting'];
  for (let i = 0; i < steps.length; i++) {
    vo.textContent = steps[i] + '…'; vn.textContent = i < 2 ? 'Same attack, same traffic…' : 'No structure to exploit…';
    await new Promise((r) => setTimeout(r, 700));
  }
  const oc = old.querySelector('.cipher'); const hexs = oc.textContent;
  for (let n = 0; n <= 24; n++) {
    const cut = Math.floor(hexs.length * (1 - n / 24));
    oc.innerHTML = `<span class="plain">${esc(n === 24 ? text : text.slice(0, Math.ceil(text.length * n / 24)))}</span>${n === 24 ? '' : '\n' + hexs.slice(0, cut)}`;
    neu.querySelector('.cipher').textContent = C.hex(C.rand(165));
    await new Promise((r) => setTimeout(r, 45));
  }
  laneNewReal();
  vo.textContent = 'Broken · message exposed'; old.classList.add('broken');
  vn.textContent = 'Still sealed · no known quantum attack'; neu.classList.add('held');
  attacking = false; $('#attack-run').disabled = false; $('#attack-run').textContent = 'Run it again';
});
function laneNewReal() { const e = C.inspect(C.seal(demoA, [demoB], { text: $('#live-in').value || ' ' })); $('#lane-new .cipher').textContent = C.hex(e.slots[0].subarray(0, 330)); }

// ---------------- keys ----------------
async function renderKeys() {
  const lock = await S.get('lock');
  $('#k-new').classList.toggle('hide', !!lock || !!me);
  $('#k-unlock').classList.toggle('hide', !lock || !!me);
  $('#k-ready').classList.toggle('hide', !me);
  renderHolder();
  if (!me) { if (location.pathname !== '/holders') setTimeout(() => (lock ? $('#u-pass') : $('#k-pass')).focus(), 50); return; }
  $('#my-fp').textContent = me.id; $('#my-hfp').textContent = C.hashId(me.hashPk);
  renderRot();
  $('#c-list').innerHTML = data.contacts.length ? data.contacts.map((c) => `<li><span class="grow">${esc(c.name)}</span><span class="mono">${c.id}</span><button data-cdel="${c.id}" type="button">Remove</button></li>`).join('') : '<li class="mono">No contacts yet.</li>';
}
async function enter(seed) {
  me = C.identity(seed);
  await loadData();
  loadOld();
  await S.set('card', C.b64u(me.card));
  $('#who').textContent = me.id.slice(0, 9); $('#who').classList.add('open'); holdBadge();
  if (data.holder && Date.now() - data.holder.at > 6 * 3600e3) Q.balance(data.holder.addr).then(async (b) => { data.holder.bal = b; data.holder.at = Date.now(); await save(); holdBadge(); resetAI(); }).catch(() => {});
  if (pending) { const p = pending; pending = null; if (p.startsWith('#')) { location.hash = p; route(); } else nav(p); } else { renderKeys(); if (location.pathname === '/holders') setTimeout(() => $('#h-card').scrollIntoView({ block: 'start' }), 80); }
}
$('#k-create').addEventListener('click', async () => {
  const p = $('#k-pass').value;
  if (p.length < 10) return toast('Use at least 10 characters.');
  if (p !== $('#k-pass2').value) return toast('The passphrases do not match.');
  await makeKey(C.newSeed(), p, 'Key created. Save your recovery code next.');
});
async function makeKey(seed, pass, msg) {
  const b = $('#k-create'); b.disabled = true; b.textContent = 'Locking…';
  try { await S.set('lock', await C.lockSeed(seed, pass)); await S.del('data'); data = { notes: [], rooms: [], contacts: [], capsules: [] }; await enter(seed); toast(msg); }
  finally { b.disabled = false; b.textContent = 'Create key'; }
}
$('#k-restore-show').addEventListener('click', () => $('#k-restore').classList.toggle('hide'));
$('#k-restore-go').addEventListener('click', async () => {
  const code = $('#k-code').value.replace(/[^0-9a-f]/gi, '').toLowerCase();
  if (code.length !== 64) return toast('A recovery code has 64 characters (0-9, a-f).');
  const p = $('#k-pass').value;
  if (p.length < 10 || p !== $('#k-pass2').value) return toast('Enter a new passphrase twice above first.');
  await makeKey(Uint8Array.from(code.match(/../g), (h) => parseInt(h, 16)), p, 'Key restored.');
});
$('#u-go').addEventListener('click', unlock);
$('#u-pass').addEventListener('keydown', (e) => { if (e.key === 'Enter') unlock(); });
async function unlock() {
  const b = $('#u-go'); b.disabled = true; b.textContent = 'Unlocking…';
  try { await enter(await C.unlockSeed(await S.get('lock'), $('#u-pass').value)); $('#u-pass').value = ''; }
  catch (e) { toast(e.message); }
  finally { b.disabled = false; b.textContent = 'Unlock'; }
}
$('#u-wipe').addEventListener('click', async () => {
  if (!confirm('Erase the key and everything stored on this device? Without your recovery code this cannot be undone.')) return;
  await S.wipe(); me = null; location.href = '/keys';
});
$('#lock-now').addEventListener('click', () => { location.href = '/'; });
$('#who').addEventListener('click', () => nav('/keys'));
$('#card-copy').addEventListener('click', () => copy(C.b64u(me.card), 'Key card copied. It is public, share it freely.'));
$('#card-link').addEventListener('click', () => copy(base() + '#c=' + C.b64u(me.card), 'Link to your key card copied.'));
$('#code-show').addEventListener('click', () => {
  const box = $('#code-box');
  if (box.classList.toggle('hide')) return;
  box.textContent = C.hex(me.seed).match(/.{4}/g).join(' ');
});
$('#c-add').addEventListener('click', async () => {
  try { const c = addContact($('#c-name').value.trim(), $('#c-card').value); await save(); $('#c-name').value = $('#c-card').value = ''; renderKeys(); toast(`${c.name} added · ${c.id}`); }
  catch (e) { toast(e.message); }
});
function renderHolder() {
  const h = me && data.holder, on = !!me && Q.isHolder(h);
  $('#h-state').textContent = !me ? 'Key locked' : !h ? 'No wallet linked' : on ? 'Holder perks on' : 'Linked · below 1,000,000 QUILL';
  $('#h-state').classList.toggle('on', on);
  $('#h-info').textContent = h ? `${Q.short(h.addr)} · ${Q.fmt(h.bal)} QUILL · checked ${when(h.at)}` : '';
  $('#h-link').textContent = !me ? 'Create or unlock your key first' : h ? 'Re-check balance' : 'Link wallet';
  $('#h-unlink').classList.toggle('hide', !h);
  $$('#h-perks li').forEach((li) => li.classList.toggle('on', on));
}
$('#h-link').addEventListener('click', async () => {
  if (!me) { window.scrollTo({ top: 0, behavior: 'smooth' }); const f = $('#k-unlock:not(.hide) #u-pass') || $('#k-pass'); setTimeout(() => f.focus(), 300); return; }
  const b = $('#h-link'); b.disabled = true; b.textContent = 'Check your wallet…';
  try {
    if (data.holder) { data.holder.bal = await Q.balance(data.holder.addr); data.holder.at = Date.now(); }
    else data.holder = await Q.link();
    await save(); holdBadge(); resetAI();
    toast(holder() ? 'Holder perks on. Thank you for holding QUILL.' : `Linked. ${Q.fmt(data.holder.bal)} QUILL found; perks start at 1,000,000.`);
  } catch (e) { toast(e.message || 'Cancelled.'); }
  finally { b.disabled = false; renderHolder(); }
});
$('#h-unlink').addEventListener('click', async () => { data.holder = undefined; await save(); holdBadge(); resetAI(); renderHolder(); toast('Wallet unlinked from this device.'); });
$('#c-list').addEventListener('click', async (e) => {
  const id = e.target.dataset.cdel; if (!id) return;
  data.contacts = data.contacts.filter((c) => c.id !== id); await save(); renderKeys();
});

// ---------------- on-device AI ----------------
let worker = null, aiReady = null, aiSeq = 0;
const waiters = new Map();
let aiInfo = null;
function ensureAI() {
  if (!worker) {
    worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
    const files = {};
    worker.onmessage = ({ data: m }) => {
      if (m.type === 'progress') {
        files[m.file] = m; const all = Object.values(files);
        const pct = all.reduce((a, f) => a + f.loaded, 0) / Math.max(1, all.reduce((a, f) => a + f.total, 0));
        $('#ai-pct').style.width = (pct * 100).toFixed(1) + '%';
        $('#ai-txt').textContent = `Downloading the AI to this device · ${(all.reduce((a, f) => a + f.loaded, 0) / 1e6).toFixed(0)} MB`;
        return;
      }
      if (m.type === 'token') { const w = waiters.get(m.id); if (w && w.onToken) w.onToken(m.t); return; }
      const w = waiters.get(m.id); if (!w) return; waiters.delete(m.id);
      m.ok ? w.res(m) : w.rej(new Error(m.error));
    };
    $('#ai-bar').classList.remove('hide');
    aiReady = call({ type: 'load', holder: holder() }).then((r) => { aiInfo = r; paiMeter(); $('#ai-txt').textContent = `AI ready · ${r.model} · on this device`; $('#ai-pct').style.width = '100%'; setTimeout(() => $('#ai-bar').classList.add('hide'), 2500); return r; })
      .catch((e) => { $('#ai-txt').textContent = 'The AI could not start on this device: ' + e.message; worker = null; throw e; });
  }
  return aiReady;
}
// Holder status changed: the next message loads the matching model.
function resetAI() { if (!worker || (aiInfo && aiInfo.holder === holder())) return; worker.terminate(); worker = null; aiReady = null; aiInfo = null; paiMeter(); }
function ai(task, text, onToken, max, history) {
  return ensureAI().then(() => call({ type: 'run', task, text, max, history }, onToken)).then((r) => r.out);
}
function call(msg, onToken) { const id = ++aiSeq; return new Promise((res, rej) => { waiters.set(id, { res, rej, onToken }); worker.postMessage({ ...msg, id }); }); }
// Small models make things up. Every answer is checked against the source text before it is shown.
const words = (s) => (s.toLowerCase().match(/[a-z0-9][a-z0-9'.,-]*[a-z0-9]|[0-9]/g) || []).map((w) => w.replace(/[.,]$/, ''));
const nums = (s) => (s.match(/\d[\d,.]*/g) || []).map((n) => n.replace(/[,.]$/, '').replace(/,/g, ''));
function grounded(line, src) {
  const sw = new Set(words(src)), sn = new Set(nums(src));
  if (nums(line).some((n) => !sn.has(n))) return false;
  const lw = words(line).filter((w) => w.length > 3);
  return lw.length > 0 && lw.filter((w) => sw.has(w)).length / lw.length >= 0.6;
}
const sentences = (s) => s.split(/(?<=[.!?])\s+|\n+/).map((x) => x.trim()).filter((x) => x.length > 2);
function check(task, out, src) {
  if (task === 'summarize') {
    const keep = out.split('\n').map((l) => l.trim()).filter((l) => /^[-*•]\s/.test(l)).map((l) => l.replace(/^[-*•]\s+/, '').replace(/\*\*/g, '')).filter((l) => grounded(l, src)).slice(0, 5);
    if (keep.length) return { text: keep.map((l) => '- ' + l).join('\n') };
    return { text: sentences(src).slice(0, 4).map((l) => '- ' + l).join('\n'), note: 'Key sentences from your note (the AI summary did not match your text, so it was not used).' };
  }
  if (task === 'title') { const t = out.split('\n')[0].replace(/^["'#\s]+|["'.\s]+$/g, '').split(/\s+/).slice(0, 7).join(' '); return grounded(t, src) || !nums(t).length ? { text: t } : { text: sentences(src)[0].split(/\s+/).slice(0, 6).join(' ') }; }
  if (task === 'tidy') {
    const a = nums(src).sort().join(), b = nums(out).sort().join();
    const bad = a !== b || sentences(out).some((l) => !grounded(l, src) && words(l).filter((w) => w.length > 3).length > 2);
    return bad ? { text: '', note: 'The AI changed or added facts, so its version was not used. Your note is untouched.' } : { text: out };
  }
  if (task === 'letter' || task === 'reply') {
    const sn = new Set(nums(src));
    if (nums(out).some((n) => !sn.has(n))) return { text: '', note: 'The AI added a number that is not in your text, so its draft was not used.' };
    if (task === 'letter') {
      const ow = new Set(words(out)), key = [...new Set(words(src).filter((w) => w.length > 3))];
      if (key.length && key.filter((w) => ow.has(w)).length / key.length < 0.5) return { text: '', note: 'The AI draft did not keep your own words and facts, so it was not used. Your letter is untouched.' };
    }
    return { text: out };
  }
  if (task === 'ask') {
    const qi = src.lastIndexOf('\n\nQuestion: '), notes = qi > 0 ? src.slice(0, qi) : src, q = qi > 0 ? src.slice(qi + 12) : '';
    const sn = new Set(nums(notes));
    const ok = out && !nums(out).some((n) => !sn.has(n)) && (grounded(out, notes) || /notes don.t say/i.test(out));
    if (ok) return { text: out };
    // fall back to the note sentences that share the most words with the question
    const qw = new Set(words(q).filter((w) => w.length > 3));
    const best = sentences(notes.replace(/^Notes:\s*/, '')).filter((s) => !s.startsWith('#')).map((s) => [words(s).filter((w) => qw.has(w)).length, s]).filter(([n]) => n > 0).sort((x, y) => y[0] - x[0]).slice(0, 2).map(([, s]) => s);
    return best.length ? { text: best.join('\n'), note: 'From your notes, word for word (the AI answer did not match them, so it was not used).' } : { text: "Your notes don't say." };
  }
  if (task === 'recap') {
    if (nums(out).some((n) => !new Set(nums(src)).has(n))) return { text: task === 'ask' ? "Your notes don't say." : '', note: 'The AI gave a number that is not in your text, so the answer was not used.' };
    return { text: out };
  }
  return { text: out };
}
async function aiInto(el, task, text, actions, max) {
  if (!text.trim()) return toast('Write something first.');
  el.textContent = 'Thinking on your device…'; el.dataset.done = '';
  let first = true;
  try {
    const raw = await ai(task, text, (t) => { if (first) { el.textContent = ''; first = false; } el.textContent += t; }, max);
    const r = check(task, raw, text); const out = r.text;
    el.textContent = out;
    if (r.note) { const n = document.createElement('div'); n.className = 'mono fine'; n.textContent = r.note; el.append(n); }
    if (!out) return;
    for (const [label, fn] of actions || []) { const b = document.createElement('button'); b.className = 'use'; b.type = 'button'; b.textContent = label; b.onclick = () => { fn(out); el.textContent = ''; }; el.append(document.createElement('br'), b); }
  } catch (e) { el.textContent = 'AI error: ' + e.message; }
  finally { el.dataset.done = '1'; }
}

// ---------------- notebook ----------------
let cur = null, saveT;
function renderNotes() {
  if (!data.notes.length) newNote(true);
  if (!cur || !data.notes.find((n) => n.id === cur)) cur = data.notes[0].id;
  const n = data.notes.find((x) => x.id === cur);
  $('#n-list').innerHTML = [...data.notes].sort((a, b) => b.t - a.t).map((x) => `<li data-id="${x.id}" class="${x.id === cur ? 'on' : ''}">${esc(x.title || 'Untitled')}<small>${when(x.t)}</small></li>`).join('');
  if (document.activeElement !== $('#n-title')) $('#n-title').value = n.title;
  if (document.activeElement !== $('#n-body')) $('#n-body').value = n.body;
  stored();
}
function stored() {
  $('#n-saved').textContent = lastBlob ? `Encrypted · ${nf(lastBlob.length)} bytes` : '';
  $('#n-stored').textContent = lastBlob ? `AES-256-GCM. Key derived from your seed with HKDF-SHA3-256. This is what sits in storage:\n\n${C.hex(lastBlob.subarray(0, 240))}…` : 'Nothing saved yet.';
}
function newNote(silent) { const n = { id: uid(), title: '', body: '', t: Date.now() }; data.notes.push(n); cur = n.id; if (!silent) { renderNotes(); $('#n-body').focus(); } }
$('#n-new').addEventListener('click', () => newNote());
$('#n-list').addEventListener('click', (e) => { const li = e.target.closest('li'); if (li) { cur = li.dataset.id; $('#n-ai').textContent = ''; renderNotes(); } });
function edited() {
  const n = data.notes.find((x) => x.id === cur); n.title = $('#n-title').value; n.body = $('#n-body').value; n.t = Date.now();
  $('#n-saved').textContent = 'Saving…';
  clearTimeout(saveT); saveT = setTimeout(async () => { await save(); renderNotes(); }, 500);
}
$('#n-title').addEventListener('input', edited);
$('#n-body').addEventListener('input', edited);
$('#n-del').addEventListener('click', async () => { if (!confirm('Delete this note?')) return; data.notes = data.notes.filter((x) => x.id !== cur); cur = null; await save(); renderNotes(); });
$$('[data-ai]').forEach((b) => b.addEventListener('click', () => {
  const task = b.dataset.ai, body = $('#n-body').value;
  const acts = { title: [['Use as title', (t) => { $('#n-title').value = t.replace(/^["']|["']$/g, ''); edited(); }]], tidy: [['Replace my note', (t) => { $('#n-body').value = t; edited(); }]], summarize: [['Add to top of note', (t) => { $('#n-body').value = t + '\n\n' + body; edited(); }]] }[task];
  aiInto($('#n-ai'), task, body, acts);
}));
// 0.34: the Journal question box asks Quantum Lens, which also searches Memory and files and shows sources.
$('#n-ask').addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || !e.target.value.trim()) return;
  e.preventDefault(); $('#ln-q').value = e.target.value.trim(); e.target.value = ''; nav('/lens'); lensAsk();
});
$('#n-share').addEventListener('click', () => {
  const n = data.notes.find((x) => x.id === cur);
  if (!n.body.trim()) return toast('This note is empty.');
  pick($('#n-ai'), 'Seal this note for…', false, (cs) => {
    const env = C.seal(me, [me, ...cs.map(recipient)], { title: n.title, body: n.body }, { kind: 'note' });
    copy(base() + '#e=' + env, `Sealed link copied (${nf(env.length)} characters). Only ${cs.map((c) => c.name).join(', ')} and you can open it.`);
  });
});
// A small inline contact picker.
function pick(el, label, multi, done) {
  if (!data.contacts.length) { el.innerHTML = 'Add a contact first: ask them for their key card and paste it on the <a class="use" href="/keys">Keys</a> page.'; return; }
  el.innerHTML = `<b>${esc(label)}</b><br>` + data.contacts.map((c) => `<label class="mono"><input type="${multi ? 'checkbox' : 'radio'}" name="pk" value="${c.id}"> ${esc(c.name)} · ${c.id.slice(0, 9)}</label><br>`).join('') + '<button class="use" type="button">Seal</button>';
  $$('#' + el.id + ' input').forEach((i) => { i.style.width = 'auto'; i.style.marginRight = '6px'; });
  el.querySelector('button').onclick = () => {
    const ids = $$('#' + el.id + ' input:checked').map((i) => i.value);
    if (!ids.length) return toast('Pick someone.');
    el.textContent = ''; done(data.contacts.filter((c) => ids.includes(c.id)));
  };
}

// ---------------- rooms ----------------
let room = null;
function renderRooms() {
  if (room && !data.rooms.find((r) => r.id === room)) room = null;
  if (!room && data.rooms.length) room = data.rooms[0].id;
  $('#r-list').innerHTML = data.rooms.map((r) => `<li data-id="${r.id}" class="${r.id === room ? 'on' : ''}">${esc(r.name)}<small>${r.msgs.length} sealed messages</small></li>`).join('');
  const r = data.rooms.find((x) => x.id === room);
  if (!r) { $('#r-name').textContent = 'No room yet'; $('#r-members').textContent = ''; return; }
  $('#r-name').textContent = r.name;
  $('#r-members').textContent = 'You, ' + r.members.map((id) => (data.contacts.find((c) => c.id === id) || { name: id.slice(0, 9) }).name).join(', ');
  const th = $('#r-thread');
  th.innerHTML = r.msgs.length ? r.msgs.map((m) => `<div class="m ${m.me ? 'me' : ''}"><small>${esc(m.me ? 'You' : m.name)} · ${when(m.t)}${m.ok ? ' · signature ✓' : ''}</small>${esc(m.text)}</div>`).join('') : '<p class="empty">No messages yet. Write one, seal it, and send the link to the room over any app.</p>';
  th.scrollTop = th.scrollHeight;
}
$('#r-list').addEventListener('click', (e) => { const li = e.target.closest('li'); if (li) { room = li.dataset.id; renderRooms(); } });
$('#r-new').addEventListener('click', () => {
  if (overLimit('rooms')) return;
  pick($('#r-ai'), 'Who is in the room?', true, async (cs) => {
    const name = prompt('Room name', cs.map((c) => c.name).join(' & ')) || 'Room';
    const r = { id: uid(), name: name.slice(0, 60), members: cs.map((c) => c.id), msgs: [] };
    data.rooms.unshift(r); room = r.id; await save(); renderRooms(); $('#r-msg').focus();
  });
});
$('#r-send').addEventListener('click', async () => {
  const r = data.rooms.find((x) => x.id === room); const text = $('#r-msg').value.trim();
  if (!r) return toast('Create a room first.');
  if (!text) return toast('Write a message first.');
  const cs = r.members.map((id) => data.contacts.find((c) => c.id === id)).filter(Boolean);
  const env = C.seal(me, [me, ...cs.map(recipient)], { text, room: { id: r.id, name: r.name, cards: [C.b64u(me.card), ...cs.map((c) => c.card)] } }, { kind: 'room' });
  r.msgs.push({ me: true, text, t: Date.now(), ok: true }); $('#r-msg').value = '';
  await save(); renderRooms();
  copy(base() + '#e=' + env, 'Sealed message copied. Paste it to the room in any app.');
});
$('#r-paste').addEventListener('input', (e) => {
  const v = e.target.value.trim(); const i = v.indexOf('#e='); const env = i >= 0 ? v.slice(i + 3) : v;
  if (env.length < 100) return;
  e.target.value = ''; location.hash = '#e=' + env;
});
$$('[data-rai]').forEach((b) => b.addEventListener('click', () => {
  const r = data.rooms.find((x) => x.id === room); if (!r || !r.msgs.length) return toast('No messages yet.');
  const conv = r.msgs.slice(-12).map((m) => `${m.me ? 'Me' : m.name}: ${m.text}`).join('\n');
  aiInto($('#r-ai'), b.dataset.rai, conv, b.dataset.rai === 'reply' ? [['Use this draft', (t) => { $('#r-msg').value = t; }]] : null, 120);
}));
async function receiveRoom(o) {
  const p = o.payload.room;
  let r = data.rooms.find((x) => x.id === p.id);
  if (!r) {
    const members = [];
    for (const card of p.cards) { const c = C.parseCard(card); if (c.id === me.id) continue; members.push(addContact('', card).id); }
    r = { id: p.id, name: p.name, members, msgs: [] }; data.rooms.unshift(r);
  }
  const sender = contactBySig(o.fromPk);
  const key = o.meta.t + ':' + C.signerId(o.fromPk);
  if (!r.msgs.some((m) => m.key === key)) {
    const mine = C.signerId(o.fromPk) === C.signerId(me.sigPk);
    if (!mine) r.msgs.push({ key, name: sender ? sender.name : 'Unknown ' + C.signerId(o.fromPk).slice(0, 4), text: o.payload.text, t: o.meta.t, ok: true });
    r.msgs.sort((a, b) => a.t - b.t);
  }
  await save(); room = r.id;
}

// ---------------- capsule ----------------
function renderCapsules() {
  $('#cap-to').innerHTML = '<option value="me">Future me</option>' + data.contacts.map((c) => `<option value="${c.id}">${esc(c.name)}</option>`).join('');
  const d = $('#cap-date'); const tmr = new Date(Date.now() + 864e5).toISOString().slice(0, 10);
  d.min = tmr; if (!d.value) d.value = new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10);
  $('#cap-list').innerHTML = data.capsules.length ? data.capsules.map((c) => `<li><span class="grow">For ${esc(c.to)}<br><span class="mono">opens ${when(c.openAt)}</span></span><button data-copen="${c.id}" type="button">View</button><button data-ccopy="${c.id}" type="button">Copy link</button></li>`).join('') : '<li class="mono">Nothing sealed yet.</li>';
}
$('#cap-seal').addEventListener('click', async () => {
  const text = $('#cap-body').value.trim(); if (!text) return toast('Write the letter first.');
  if (overLimit('capsules')) return;
  const openAt = Date.parse($('#cap-date').value + 'T00:00:00Z');
  if (!(openAt > Date.now())) return toast('Pick a date in the future.');
  const to = $('#cap-to').value, c = data.contacts.find((x) => x.id === to);
  const env = C.seal(me, c ? [me, recipient(c)] : [me], { text }, { kind: 'capsule', openAt, to: c ? c.name : 'me' });
  data.capsules.unshift({ id: uid(), to: c ? c.name : 'future me', openAt, env, t: Date.now() });
  $('#cap-body').value = ''; await save(); renderCapsules();
  copy(base() + '#e=' + env, `Capsule sealed until ${when(openAt)}. Link copied. Keep it somewhere safe.`);
});
$('#cap-list').addEventListener('click', (e) => {
  const c = data.capsules.find((x) => x.id === (e.target.dataset.copen || e.target.dataset.ccopy)); if (!c) return;
  if (e.target.dataset.ccopy) copy(base() + '#e=' + c.env, 'Capsule link copied.'); else location.hash = '#e=' + c.env;
});
$('#cap-ai').addEventListener('click', () => aiInto($('#cap-out'), 'letter', $('#cap-body').value, [['Use this letter', (t) => { $('#cap-body').value = t; }]], 220));

// ---------------- opening an envelope ----------------
let countT;
async function renderEnvelope(str) {
  const el = $('#env'); clearInterval(countT);
  let e;
  try { e = C.inspect(str); } catch { el.innerHTML = '<h3>This link is damaged.</h3><p>Ask the sender to copy it again.</p>'; return; }
  const sender = me && contactBySig(e.fromPk);
  const kind = { note: 'Sealed note', room: 'Room message', capsule: 'Time capsule', tip: 'Sealed tip' }[e.meta.kind] || 'Sealed envelope';
  const head = `<h3>${kind}</h3><div class="kv">
    <span>Signed by</span><span>${sender ? esc(sender.name) + ' · ' : ''}<span class="mono">${C.signerId(e.fromPk)}</span> <b class="${e.signed ? 'good' : 'bad'}">${e.signed ? 'ML-DSA-65 signature valid' : 'signature INVALID'}</b></span>
    <span>Sealed</span><span>${when(e.meta.t)}</span>
    <span>Recipients</span><span>${e.meta.n} (each wrapped with ML-KEM-768 + X25519)</span>
    <span>Size</span><span>${nf(e.size)} bytes</span>
    ${e.meta.kind === 'capsule' ? `<span>Opens</span><span>${when(e.meta.openAt)}</span>` : ''}</div>`;
  if (!e.signed) { el.innerHTML = head + '<p class="body bad">This envelope was changed after it was sealed. It will not be opened.</p>'; return; }
  if (e.meta.kind === 'capsule' && Date.now() < e.meta.openAt) {
    el.innerHTML = head + '<div class="count" id="cd"></div><p>The date is part of the signed envelope. This app will not open it early.</p>';
    const tick = () => { const s = Math.max(0, Math.floor((e.meta.openAt - Date.now()) / 1000)); $('#cd').textContent = `${Math.floor(s / 86400)}d ${String(Math.floor(s % 86400 / 3600)).padStart(2, '0')}h ${String(Math.floor(s % 3600 / 60)).padStart(2, '0')}m ${String(s % 60).padStart(2, '0')}s`; if (!s) { clearInterval(countT); renderEnvelope(str); } };
    tick(); countT = setInterval(tick, 1000); return;
  }
  if (!me) { pending = location.hash; el.innerHTML = head + `<div class="row"><a class="btn" href="/keys">Unlock to open</a></div>`; return; }
  let o;
  try { o = withKeys((k) => C.open(k, str)); } catch (err) { el.innerHTML = head + `<p class="body bad">${esc(err.message)}</p>`; return; }
  if (e.meta.kind === 'room') { await receiveRoom(o); el.innerHTML = head + `<div class="body">${esc(o.payload.text)}</div><div class="row"><a class="btn" href="/rooms">Go to ${esc(o.payload.room.name)}</a></div>`; return; }
  if (e.meta.kind === 'note') {
    el.innerHTML = head + `<div class="body"><b>${esc(o.payload.title || 'Untitled')}</b>\n\n${esc(o.payload.body)}</div><div class="row"><button class="btn" id="env-save" type="button">Save to my notebook</button></div>`;
    $('#env-save').onclick = async () => { const n = { id: uid(), title: o.payload.title, body: o.payload.body, t: Date.now() }; data.notes.push(n); cur = n.id; await save(); nav('/notebook'); };
    return;
  }
  if (e.meta.kind === 'tip' && o.payload.tip) {
    const t = o.payload.tip;
    el.innerHTML = head + `<div class="tipbox"><div class="eb">QUILL tip</div><div class="tipamt">${esc(TP.fmt(t.amount))} <small>QUILL</small></div><div class="kv"><span>From wallet</span><span class="mono">${esc(t.from)}</span><span>To wallet</span><span class="mono">${esc(t.to)}</span><span>Transaction</span><span class="mono">${esc(t.tx)}</span></div><p class="tipv" id="tipv">Checking the transfer on Robinhood Chain…</p></div>` + (o.payload.text ? `<div class="body">${esc(o.payload.text)}</div>` : '');
    TP.check(t).then((v) => { const p = $('#tipv'); if (!p) return; p.className = 'tipv ' + (v.ok ? 'good' : 'bad'); p.textContent = v.ok ? `Verified on Robinhood Chain · block ${nf(v.block)}` : v.why; }).catch((err) => { const p = $('#tipv'); if (p) { p.className = 'tipv bad'; p.textContent = err.message; } });
    return;
  }
  el.innerHTML = head + `<div class="body">${esc(o.payload.text)}</div>`;
}


// ---------------- private AI chat ----------------
// Plain chat with the on-device model. The meter reads the browser's own network log
// (Performance API) from Send to the last word, so "nothing left this device" is measured, not claimed.
const chat = [];
let chatBusy = false;
let chatId = uid();
// ---------------- quantum memory (0.33) ----------------
const mem = () => MEM.ensure(data);
function paiMem() {
  const el = $('#pai-mem'); if (!el) return;
  if (!me) { el.innerHTML = 'Quantum Memory: <a href="/memory">unlock your key</a> and the AI can remember you, sealed to your key.'; return; }
  const st = MEM.stats(mem());
  el.innerHTML = `Quantum Memory · ${st.facts} remembered · chats ${mem().on ? 'kept' : 'not kept'} · sealed to your key · <a href="/memory">open</a>`;
}
async function keepChat() { if (me && mem().on && MEM.upsertChat(mem(), chatId, chat)) await save(); }
function renderMemory() {
  const m = mem();
  $('#mem-on').checked = m.on;
  $('#mem-facts').innerHTML = m.facts.length ? [...m.facts].sort((a, b) => b.t - a.t).map((f) => `<li><span class="grow">${esc(f.text)}<br><span class="mono">${when(f.t)}</span></span><button data-mfdel="${f.id}" type="button">Forget</button></li>`).join('') : '<li><span class="mono">Nothing remembered yet.</span></li>';
  $('#mem-chats').innerHTML = m.chats.length ? [...m.chats].sort((a, b) => b.t - a.t).map((c) => `<li><span class="grow">${esc(c.title)}<br><span class="mono">${c.msgs.length} messages · ${when(c.t)}</span></span><button data-mcopen="${c.id}" type="button">Open</button><button data-mcdel="${c.id}" type="button">Forget</button></li>`).join('') : `<li><span class="mono">${m.on ? 'No kept chats yet. Your next Private AI chat will show up here.' : 'Not keeping chats. Turn it on above if you want to.'}</span></li>`;
  $('#mem-size').textContent = lastBlob ? `Your sealed data on this device: ${nf(lastBlob.length)} bytes, memory included.` : '';
}
async function memAdd() {
  try { MEM.addFact(mem(), $('#mem-in').value); } catch (e) { return toast(e.message); }
  $('#mem-in').value = ''; await save(); renderMemory(); toast('Remembered. Sealed to your key.');
}
$('#mem-add').addEventListener('click', memAdd);
$('#mem-in').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); memAdd(); } });
$('#mem-on').addEventListener('change', async (e) => {
  mem().on = e.target.checked;
  if (mem().on) MEM.upsertChat(mem(), chatId, chat);
  await save(); renderMemory(); toast(mem().on ? 'Chats will be kept, sealed to your key.' : 'New chats will not be kept. Kept ones stay until you forget them.');
});
$('#mem-facts').addEventListener('click', async (e) => { const b = e.target.closest('[data-mfdel]'); if (!b) return; MEM.removeFact(mem(), b.dataset.mfdel); await save(); renderMemory(); toast('Forgotten.'); });
$('#mem-chats').addEventListener('click', async (e) => {
  const o = e.target.closest('[data-mcopen]'), d = e.target.closest('[data-mcdel]');
  if (d) { if (!confirm('Forget this chat?')) return; MEM.removeChat(mem(), d.dataset.mcdel); await save(); renderMemory(); return toast('Chat forgotten.'); }
  if (o) { const c = mem().chats.find((x) => x.id === o.dataset.mcopen); if (!c || chatBusy) return; chat.length = 0; chat.push(...c.msgs.map((m) => ({ ...m }))); chatId = c.id; nav('/ai'); paiRender(); }
});
$('#mem-forget').addEventListener('click', async () => {
  if (!confirm('Forget everything in your Quantum Memory? This cannot be undone.')) return;
  MEM.forgetAll(mem()); await save(); renderMemory(); toast('Your memory is empty now.');
});

// ---------------- quantum lens (0.34) ----------------
let lnFiles = [], lnBusy = false;
function renderLens() {
  const m = mem();
  $('#ln-cj').textContent = data.notes.filter((n) => (n.title || '').trim() || (n.body || '').trim()).length;
  $('#ln-cm').textContent = m.facts.length; $('#ln-cc').textContent = m.chats.length; $('#ln-cf').textContent = lnFiles.length;
  $('#ln-files').innerHTML = lnFiles.map((f) => `<li><span class="grow">${esc(f.name)}<br><span class="mono">${f.sealed ? 'sealed .qqf · opened with your key · ' : ''}${kb(f.size)} of text</span></span><button data-lnrm="${f.id}" type="button">Remove</button></li>`).join('');
}
const lnUse = () => ({ journal: $('#ln-sj').checked, memory: $('#ln-sm').checked, chat: $('#ln-sc').checked, file: $('#ln-sf').checked });
const lnMark = (h) => LENS.marks(h.text, h.hit).map(([t, on]) => on ? `<mark>${esc(t)}</mark>` : esc(t)).join('');
const lnCite = (t) => esc(t).replace(/\[(\d+)\]/g, '<a class="cite" href="#ln-h$1" data-cite="$1">$1</a>');
async function lensAsk() {
  const q = $('#ln-q').value.trim(); if (!q || lnBusy || !me) return;
  lnBusy = true; $('#ln-go').disabled = true; const out = $('#ln-out'), list = $('#ln-hits'); out.dataset.done = '';
  try {
    const t0 = performance.now();
    const docs = LENS.gather(data, lnFiles, lnUse()), ps = LENS.passages(docs), hits = LENS.search(ps, q);
    const ms = performance.now() - t0;
    $('#ln-meter').textContent = `Searched ${nf(ps.length)} passages from ${nf(docs.length)} sources on this device in ${ms < 1 ? '<1' : ms.toFixed(0)} ms.`;
    list.innerHTML = hits.map((h, i) => `<li id="ln-h${i + 1}"><div class="ln-hh"><span class="ln-n">${i + 1}</span><b>${esc(LENS.KINDS[h.kind])}</b><span class="mono">${esc(h.title)}${h.t ? ' · ' + when(h.t) : ''}</span>${h.kind === 'journal' ? `<button class="use" type="button" data-lnopen="${esc(h.ref)}">Open note</button>` : ''}</div><p>${lnMark(h)}</p></li>`).join('');
    if (!hits.length) { out.innerHTML = `<p class="ln-ans">Nothing in your sources matches those words.</p><p class="fine">Try the words you would have written, or add a file below.</p>`; return; }
    const quoted = LENS.quote(hits, q);
    if (!$('#ln-ai').checked) { out.innerHTML = `<p class="ln-ans">${lnCite(quoted.text)}</p><p class="mono fine">From your sources, word for word.</p>`; return; }
    out.innerHTML = `<p class="ln-ans">${lnCite(quoted.text)}</p><p class="mono fine" id="ln-st">From your sources, word for word. The on-device AI is writing an answer…</p>`;
    try {
      const raw = await ai('lens', LENS.prompt(q, hits), null, 160);
      const r = LENS.checkAnswer(raw, hits, q);
      out.innerHTML = `<p class="ln-ans">${lnCite(r.text)}</p><p class="mono fine">${r.ai ? 'Written by the on-device AI. Every sentence matched the source it cites.' : esc(r.note || 'From your sources, word for word.')}</p>`;
    } catch (e) { const st = $('#ln-st'); if (st) st.textContent = `From your sources, word for word. (The AI could not run here: ${e.message})`; }
  } finally { lnBusy = false; $('#ln-go').disabled = false; out.dataset.done = '1'; }
}
$('#ln-form').addEventListener('submit', (e) => { e.preventDefault(); lensAsk(); });
$('#ln-use').addEventListener('change', () => { if ($('#ln-q').value.trim() && $('#ln-hits').innerHTML) lensAsk(); });
$('#ln-hits').addEventListener('click', (e) => { const b = e.target.closest('[data-lnopen]'); if (b && data.notes.find((n) => n.id === b.dataset.lnopen)) { cur = b.dataset.lnopen; nav('/notebook'); } });
$('#ln-out').addEventListener('click', (e) => { const a = e.target.closest('[data-cite]'); if (!a) return; e.preventDefault(); const li = $('#ln-h' + a.dataset.cite); if (li) { li.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); li.classList.remove('flash'); void li.offsetWidth; li.classList.add('flash'); } });
$('#ln-files').addEventListener('click', (e) => { const b = e.target.closest('[data-lnrm]'); if (!b) return; lnFiles = lnFiles.filter((f) => f.id !== b.dataset.lnrm); renderLens(); });
$('#ln-file').addEventListener('change', async (e) => {
  const fs = [...e.target.files]; e.target.value = ''; if (!fs.length || !me) return;
  const bad = [];
  for (const f of fs) {
    if (lnFiles.length >= LENS.MAX_FILES) { bad.push(`${f.name}: Lens holds ${LENS.MAX_FILES} files at a time`); continue; }
    try {
      let bytes = await readFile(f), name = f.name, sealed = false;
      if (/\.qqf$/i.test(name)) {
        const o = openWithKeys(bytes); sealed = true;
        const parts = o.meta.files > 1 ? F.unbundle(o.data) : [{ name: o.meta.name, bytes: o.data }];
        for (const p of parts || []) { try { const text = LENS.fileText(p.name, p.bytes); lnFiles.push({ id: uid(), name: p.name, text, size: p.bytes.length, sealed, t: o.meta.t }); } catch (x) { bad.push(`${p.name}: ${x.message}`); } }
        continue;
      }
      const text = LENS.fileText(name, bytes); lnFiles.push({ id: uid(), name, text, size: bytes.length, sealed, t: f.lastModified || 0 });
    } catch (x) { bad.push(`${f.name}: ${x.message}`); }
  }
  $('#ln-fname').textContent = bad.length ? bad.join(' · ') : 'Choose or drop more files';
  renderLens();
});
dropZone($('#ln-drop'), $('#ln-file'));

function paiMeter(extra) {
  $('#pai-model').textContent = aiInfo ? aiInfo.model : 'Not loaded yet';
  $('#pai-dev').textContent = aiInfo ? (aiInfo.device === 'webgpu' ? 'Your GPU (WebGPU)' : 'Your CPU (WebAssembly)') : 'Loads on first message';
  if (extra) Object.entries(extra).forEach(([k, v]) => { $(k).textContent = v; });
}
function paiRender() {
  const log = $('#pai-log');
  if (!chat.length) { log.innerHTML = $('#pai-empty').innerHTML; return; }
  log.innerHTML = chat.map((m, i) => `<div class="msg ${m.role === 'user' ? 'me' : 'bot'}"><span class="mby mono">${m.role === 'user' ? 'You' : 'On-device AI'}</span><div class="txt" data-i="${i}">${esc(m.content)}</div></div>`).join('');
  log.scrollTop = log.scrollHeight;
}
const TOPIC = /\b(quantum|post-quantum|quantum-safe|quantum-resistant|crypto\w*|encrypt\w*|decrypt\w*|lattice\w*|kyber|ml-kem|ml-dsa|x25519|shor'?s?|grover'?s?|rsa|elliptic|signatures?|keys?|passphrases?|seed|recovery|privacy|secure|security|servers?|stored?|quantaquill|capsules?|whisper|journal|vault|wallet|token|browsers?|audit\w*)\b/i;
const mw = (s) => words(s).flatMap((w) => w.split('-')).filter((w) => w.length > 3);
function paiFacts(q) {
  if (!TOPIC.test(q)) return '';
  const qw = new Set(mw(q).filter((w) => !['what','does','this','that','with','have','from','your','will','when','which','there','about','explain','tell','sentences','three','quantaquill'].includes(w)));
  const items = [...document.querySelectorAll('.faq details')].map((d) => d.querySelector('p').textContent.trim());
  const ranked = items.map((t) => [new Set(mw(t).filter((w) => qw.has(w))).size, t]).sort((a, b) => b[0] - a[0]);
  const top = ranked.filter(([n]) => n > 0).slice(0, 1).map(([, t]) => t);
  return (top.length ? top : [items[0]]).join('\n');
}
function paiGround(out, facts) {
  const sn = new Set(nums(facts));
  const keep = sentences(out || '').filter((l) => !nums(l).some((n) => !sn.has(n)) && grounded(l, facts));
  if (keep.length && keep.length >= sentences(out || '').length * 0.6) return keep.join(' ');
  return facts + '\n\n— Quantaquill FAQ';
}
async function paiSend(text) {
  text = text.trim();
  if (!text || chatBusy) return;
  chatBusy = true; $('#pai-send').disabled = true; $('#pai-in').value = '';
  const history = chat.slice();
  const rem = MEM.parseRemember(text);
  if (rem) {
    chat.push({ role: 'user', content: text });
    if (!me) chat.push({ role: 'assistant', content: 'Unlock your key first, so this can be sealed to it. Then say it again.' });
    else { try { const f = MEM.addFact(mem(), rem); chat.push({ role: 'assistant', content: `Remembered, sealed to your key: "${f.text}". You can see or forget it on the Memory page.` }); await save(); } catch (e) { chat.push({ role: 'assistant', content: e.message }); } }
    await keepChat(); chatBusy = false; $('#pai-send').disabled = false; paiRender(); paiMem(); $('#pai-log').dataset.done = '1'; return;
  }
  chat.push({ role: 'user', content: text }, { role: 'assistant', content: 'Thinking on your device…' });
  paiRender();
  const box = () => $(`#pai-log .txt[data-i="${chat.length - 1}"]`);
  try {
    await ensureAI();
    const t0 = performance.now();
    let first = true, chunks = 0, tFirst = 0;
    // Questions about crypto or Quantaquill get the site's own FAQ as facts, and the answer is checked against them.
    const facts = paiFacts(text);
    let prompt = facts ? `Facts:\n${facts}\n\nAnswer the question in 2 to 4 sentences using only these facts.\nQuestion: ${text}` : text, used = [];
    if (!facts && me) ({ prompt, used } = MEM.promptWith(mem(), text));
    const out = await ai('chat', prompt, (t) => {
      if (first) { chat[chat.length - 1].content = ''; first = false; tFirst = performance.now(); }
      chunks++; chat[chat.length - 1].content += t; const b = box(); if (b) { b.textContent = chat[chat.length - 1].content; $('#pai-log').scrollTop = 1e9; }
    }, 320, aiInfo && /1\.[57]B/.test(aiInfo.model) ? history : []); // the 0.5B model mixes up earlier turns, so it answers each message on its own
    const t1 = performance.now();
    chat[chat.length - 1].content = facts ? paiGround(out, facts) : (out || '(no answer)');
    const reqs = performance.getEntriesByType('resource').filter((r) => r.startTime >= t0 && r.startTime <= t1);
    const hosts = [...new Set(reqs.map((r) => { try { return new URL(r.name).host; } catch { return r.name; } }))];
    paiMeter({
      '#pai-req': String(reqs.length),
      '#pai-sent': reqs.length ? 'Check: ' + hosts.join(', ') : '0 B',
      '#pai-speed': chunks && t1 > tFirst ? `${(chunks / ((t1 - tFirst) / 1000)).toFixed(1)} tokens/s · ${((t1 - t0) / 1000).toFixed(1)} s` : '—',
    });
    $('#pai-proof').classList.toggle('clean', reqs.length === 0);
    $('#pai-verdict').textContent = (reqs.length ? `${reqs.length} request(s) happened while answering. Look at them in your browser's Network tab.` : 'Zero requests while answering. Your words stayed on this device.') + (used.length ? ` It used ${used.length} thing${used.length > 1 ? 's' : ''} from your Quantum Memory.` : '');
  } catch (e) {
    chat[chat.length - 1].content = 'The AI could not run here: ' + e.message;
  } finally {
    chatBusy = false; $('#pai-send').disabled = false; paiRender(); $('#pai-log').dataset.done = '1';
    keepChat().then(paiMem).catch(() => {});
  }
}
$('#pai-form').addEventListener('submit', (e) => { e.preventDefault(); $('#pai-log').dataset.done = ''; paiSend($('#pai-in').value); });
$('#pai-in').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); $('#pai-form').requestSubmit(); } });
$('#pai-log').addEventListener('click', (e) => { const b = e.target.closest('[data-starter]'); if (b) { $('#pai-log').dataset.done = ''; paiSend(b.textContent); } });
$('#pai-clear').addEventListener('click', () => { if (chatBusy) return; chat.length = 0; chatId = uid(); paiRender(); toast(me && mem().on ? 'New chat. The last one is kept in your Quantum Memory.' : 'Chat cleared. It was only ever in this tab.'); });
$('#pai-save').addEventListener('click', async () => {
  if (!chat.length) return toast('Nothing to save yet.');
  if (!me) { pending = '/ai'; toast('Unlock your key first. Then save again.'); nav('/keys'); return; }
  const body = chat.map((m) => `${m.role === 'user' ? 'You' : 'AI'}: ${m.content}`).join('\n\n');
  const n = { id: uid(), title: 'Chat · ' + chat[0].content.slice(0, 48), body, t: Date.now() };
  data.notes.push(n); await save();
  toast(`Saved to your Journal, encrypted · ${nf(lastBlob.length)} bytes`);
});
paiRender(); paiMeter(); paiMem();
// Inside the extension itself, the "Add to Chrome" links are not needed.
if (location.protocol === 'chrome-extension:') document.querySelectorAll('.getx, #extension').forEach((e) => e.remove());

// ---------------- post-quantum ----------------
const qLink = (c) => location.origin + '/quantum#claim=' + c.code + '&tx=' + c.tx;
function renderQuantum() {
  $('#qc-go').textContent = me ? 'Make a claim' : 'Create or unlock your key first';
  const list = (me && data.claims) || [];
  $('#qc-list').innerHTML = list.map((c) => `<li><span class="grow">${esc(Q.short(c.wallet))} → key ${esc(c.key.slice(0, 8))}…<br><span class="mono">${esc(when(c.time))} · block ${nf(c.block)}</span></span><button data-qcopy="${c.id}" type="button">Copy link</button></li>`).join('');
}
async function qCheck(addr) {
  const out = $('#qx-out'); out.className = 'nv-out'; out.textContent = 'Reading Robinhood Chain…';
  try {
    const r = await QT.exposure(addr);
    if (r.kind === 'contract') { out.innerHTML = '<b>This is a smart contract,</b> not a wallet key. Its safety depends on who controls it.'; return; }
    if (r.kind === 'hidden') { out.classList.add('ok'); out.innerHTML = `<b>Public key not revealed.</b> This address has never sent a transaction on Robinhood Chain, so only a hash of its key is public. Hashes are not broken by Shor’s algorithm.<br><span class="mono">${esc(r.addr)} · 0 transactions sent</span>`; return; }
    out.innerHTML = `<b>Public key revealed.</b> This address has sent ${nf(r.sent)} transaction${r.sent === 1 ? '' : 's'}, so its public key is on chain. That is normal for every active wallet and safe against today’s computers. A future large quantum computer could target it. You can make a claim below now, and move to a post-quantum account when the chain supports one.<br><span class="mono">${esc(r.addr)}</span>`;
  } catch (e) { out.classList.add('bad'); out.textContent = e.message; }
}
$('#qx-go').addEventListener('click', () => qCheck($('#qx-addr').value));
// ---------------- Quantum Security (0.23) ----------------
const scGroups = { wallet: 'Your wallet', key: 'Your Quantaquill key', device: 'This device' };
async function scRun(addr) {
  const out = $('#qsc-out'); addr = String(addr ?? $('#qsc-addr').value).trim();
  out.innerHTML = '<p class="mono note">Reading Robinhood Chain and this browser…</p>';
  try {
    const card = await S.get('card');
    const mineId = me?.id || (card ? C.parseCard(card).id : null);
    const [wallet, device] = await Promise.all([addr ? SE.walletFacts(addr) : null, SE.deviceFacts({ hasKey: !!(await S.get('lock')) })]);
    const r = SE.score({ wallet, device, mineId });
    const label = { strong: 'Strong', fair: 'Fair', weak: 'Weak', none: '—' }[r.band];
    let h = `<div class="sc-top sc-${r.band}"><div class="sc-n">${r.score}<small>/100</small></div><div><b>${label}</b><br><span class="mono">${r.got} of ${r.max} points${r.partial ? ' · partial: add a wallet address for the full score' : ''}${wallet ? ' · ' + esc(B.short(wallet.addr)) : ''}</span></div></div><div class="sc-bar"><i style="width:${r.score}%"></i></div>`;
    for (const g of Object.keys(scGroups)) {
      const cs = r.checks.filter((c) => c.group === g);
      h += `<p class="sc-g">${scGroups[g]}</p>` + cs.map((c) => okLi(c.state === 'ok' ? true : c.state === 'na' ? null : false, `${c.label} · ${c.state === 'na' ? 'not counted' : c.got + '/' + c.max}`, c.detail + (c.fix && c.state !== 'ok' ? ' → ' + c.fix : ''))).join('');
    }
    if (device.persisted === false) h += '<div class="row"><button class="btn small ghost" id="qsc-keep" type="button">Keep my data</button></div>';
    out.innerHTML = h;
    $('#qsc-keep')?.addEventListener('click', async () => {
      let ok = false; try { ok = await navigator.storage.persist(); } catch { ok = false; }
      toast(ok ? 'The browser will keep your data.' : 'The browser said no. Keep your recovery code safe, and try again after using the site more.'); if (ok) scRun(addr);
    });
  } catch (e) { out.innerHTML = okLi(false, 'Could not check', e.message); }
}
$('#qsc-go').addEventListener('click', () => scRun());
$('#qsc-addr').addEventListener('keydown', (e) => { if (e.key === 'Enter') scRun(); });
$('#qsc-mine').addEventListener('click', async () => {
  try {
    if (!globalThis.ethereum) throw new Error('No browser wallet found. Paste an address instead.');
    const [a] = await globalThis.ethereum.request({ method: 'eth_requestAccounts' });
    $('#qsc-addr').value = a; scRun(a);
  } catch (e) { toast(e.message || 'Cancelled.'); }
});
$('#qx-mine').addEventListener('click', async () => {
  try {
    if (!globalThis.ethereum) throw new Error('No browser wallet found. Paste an address instead.');
    const [a] = await globalThis.ethereum.request({ method: 'eth_requestAccounts' });
    $('#qx-addr').value = a; qCheck(a);
  } catch (e) { toast(e.message || 'Cancelled.'); }
});
$('#qc-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const b = $('#qc-go'), st = $('#qc-st'); b.disabled = true;
  try {
    st.textContent = 'Sign the claim message in your wallet. It is not a transaction.';
    const rec = await QT.signWithWallet(me);
    st.textContent = 'Preparing and simulating the record transaction…';
    const p = await B.prepare(B.callNote(B.KIND.claim, QT.claimHash(rec)), { from: QT.parseClaim(rec).wallet });
    if (!p.enough) throw new Error('This wallet needs a little ETH on Robinhood Chain for the network fee.');
    st.textContent = `Simulation passed · network fee about ${eth(p.cost)} ETH. Confirm in your wallet: a QuillBook record, 0 ETH.`;
    const tx = await N.send(p);
    st.textContent = 'Sent. Waiting for a block…';
    const rc = await N.waitReceipt(tx);
    if (rc.status !== '0x1') throw new Error('The transaction failed on chain.');
    const code = QT.encode(rec), v = await QT.verify(code, tx);
    if (!v.ok) throw new Error(v.why);
    const c = { id: uid(), wallet: v.wallet, key: v.key, tx, block: v.block, time: v.time, code };
    (data.claims ||= []).unshift(c); await save(); renderQuantum();
    $('#qcc-w').textContent = c.wallet; $('#qcc-k').textContent = v.id; $('#qcc-t').textContent = when(c.time); $('#qcc-b').textContent = nf(c.block); $('#qcc-tx').textContent = tx;
    $('#qc-cert').classList.remove('hide'); $('#qc-copy').dataset.id = c.id;
    st.textContent = 'Claim recorded.';
  } catch (e) { st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#qc-copy').addEventListener('click', () => { const c = (data.claims || []).find((x) => x.id === $('#qc-copy').dataset.id); if (c) copy(qLink(c), 'Claim link copied. Anyone can check it.'); });
$('#qc-list').addEventListener('click', (e) => { const c = (data.claims || []).find((x) => x.id === e.target.dataset.qcopy); if (c) copy(qLink(c), 'Claim link copied.'); });
$('#qv-go').addEventListener('click', async () => {
  const out = $('#qv-out'), v = $('#qv-in').value.trim();
  if (!v) return toast('Paste a claim link first.');
  const m = v.match(/#claim=([A-Za-z0-9_-]+)(?:&tx=(0x[0-9a-fA-F]{64}))?/);
  out.className = 'nv-out'; out.textContent = 'Checking both signatures and the chain…';
  try {
    const r = m ? await QT.verify(m[1], m[2]) : { ok: false, why: 'This is not a claim link.' };
    out.classList.add(r.ok ? 'ok' : 'bad');
    out.innerHTML = r.ok
      ? `<b>Valid claim.</b> Wallet ${esc(r.wallet)} is linked to ML-DSA-65 key ${esc(r.id)}, recorded ${esc(when(r.time))}.<br><span class="mono">block ${nf(r.block)} · ${esc(r.tx)}</span>`
      : `<b>Not valid.</b> ${esc(r.why)}`;
  } catch (e) { out.classList.add('bad'); out.textContent = e.message; }
});

// ---------------- ZK holder pass ----------------
const ZK = location.origin + '/zk/';
let zkSecret = null, zkAddr = null;
async function zkKey() { if (!zkSecret) { const r = await PS.deriveSecret(); zkSecret = r.secret; zkAddr = r.addr; } return { secret: zkSecret, addr: zkAddr }; }
$('#zk-reg').addEventListener('click', async () => {
  const b = $('#zk-reg'), st = $('#zk-reg-st'); b.disabled = true;
  try {
    st.textContent = 'Sign the pass message in your wallet…';
    const { secret, addr } = await zkKey();
    st.textContent = 'Checking whether this wallet is already registered…';
    const g = await PS.group(parseInt(await N.rpc('eth_blockNumber', []), 16), 0n);
    const r = g.registered.get(addr);
    if (r && r.key === PS.keyOf(secret)) { st.textContent = 'Already registered. Go to step 2.'; return; }
    st.textContent = 'Simulating the 0 QUILL transfer…';
    const p = await PS.prepareRegister(addr, secret);
    st.textContent = 'Simulation passed. Confirm in your wallet: it sends 0 QUILL to your pass key.';
    const tx = await PS.sendRegister(p);
    st.textContent = 'Sent. Waiting for a block…';
    const rc = await N.waitReceipt(tx);
    st.textContent = rc.status === '0x1' ? 'Registered. Go to step 2.' : 'The transaction failed on chain.';
  } catch (e) { st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#zk-make').addEventListener('click', async () => {
  const b = $('#zk-make'), st = $('#zk-make-st'), scope = $('#zk-scope').value.trim();
  if (!scope) return toast('Write a purpose first, like a room name.');
  b.disabled = true;
  try {
    st.textContent = 'Sign the pass message in your wallet…';
    const { secret, addr } = await zkKey();
    st.textContent = 'Rebuilding the holder group from the chain and making the proof on this device…';
    const r = await PS.makePass({ secret, addr, scope, message: $('#zk-msg').value.trim(), base: ZK });
    st.textContent = `Pass made. You are one of ${r.size} registered holders.`;
    copy(location.origin + '/holders#pass=' + r.code, 'Pass link copied. It proves you hold QUILL without showing your wallet.');
  } catch (e) { st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#zk-check').addEventListener('click', async () => {
  const out = $('#zk-out'), v = $('#zk-in').value.trim();
  if (!v) return toast('Paste a pass link first.');
  out.className = 'nv-out'; out.textContent = 'Rebuilding the holder group from the chain and checking the proof…';
  try {
    const r = await PS.verifyPass(v, { base: ZK });
    out.classList.add(r.ok ? 'ok' : 'bad');
    const meta = r.block ? `<br><span class="mono">purpose “${esc(r.scope)}”${r.message ? ` · message “${esc(r.message)}”` : ''} · block ${nf(r.block)} · group of ${r.size} · pass ID ${esc(String(r.nullifier).slice(0, 12))}…</span>` : '';
    out.innerHTML = (r.ok ? `<b>Valid.</b> Made by a wallet that held at least ${esc(Number(r.min).toLocaleString('en-US'))} QUILL at block ${nf(r.block)}. Which wallet stays hidden.` : `<b>Not valid.</b> ${esc(r.why)}`) + meta + (r.ok && r.size < 5 ? '<br><span class="mono">Small group: with fewer than 5 registered holders, hiding is weak.</span>' : '');
  } catch (e) { out.classList.add('bad'); out.textContent = e.message; }
});

// ---------------- sealed tips ----------------
function renderTips() {
  const sel = $('#tip-to'), prev = sel.value;
  sel.innerHTML = data.contacts.length ? data.contacts.map((c) => `<option value="${c.id}">${esc(c.name)}</option>`).join('') : '<option value="">Add a contact on the Keys page first</option>';
  if (prev && data.contacts.find((c) => c.id === prev)) sel.value = prev;
  const c = data.contacts.find((x) => x.id === sel.value); $('#tip-addr').value = (c && c.wallet) || '';
  const t = data.tips || [];
  $('#tip-list').innerHTML = t.map((x) => `<li><span class="grow">${esc(TP.fmt(x.amount))} QUILL to ${esc(x.name)}<br><span class="mono">${esc(when(x.t))} · ${x.tx.slice(0, 12)}…</span></span><button data-tipcopy="${x.id}" type="button">Copy link</button></li>`).join('');
}
$('#tip-to').addEventListener('change', () => { const c = data.contacts.find((x) => x.id === $('#tip-to').value); $('#tip-addr').value = (c && c.wallet) || ''; });
$('#tip-go').addEventListener('click', async () => {
  const b = $('#tip-go'), st = $('#tip-st');
  const c = data.contacts.find((x) => x.id === $('#tip-to').value);
  if (!c) return toast('Add the person as a contact on the Keys page first, so the note can be sealed to them.');
  b.disabled = true;
  try {
    const amount = TP.toWei($('#tip-amt').value), to = $('#tip-addr').value.trim();
    st.textContent = 'Preparing and simulating the transfer…';
    const p = await TP.prepare(to, amount);
    st.textContent = 'Simulation passed. Confirm the transfer in your wallet.';
    const tx = await TP.send(p);
    st.textContent = 'Sent. Waiting for a block…';
    const rc = await N.waitReceipt(tx);
    if (rc.status !== '0x1') throw new Error('The transfer failed on chain. Nothing was sealed.');
    const tip = { tx, from: p.from, to: to.toLowerCase(), amount: amount.toString(), chain: N.CHAIN.id };
    const env = C.seal(me, [me, recipient(c)], { text: $('#tip-note').value.trim(), tip }, { kind: 'tip' });
    c.wallet = to; (data.tips ||= []).unshift({ id: uid(), name: c.name, amount: tip.amount, tx, env, t: Date.now() });
    $('#tip-note').value = ''; $('#tip-amt').value = ''; await save(); renderTips();
    st.textContent = `Sent ${TP.fmt(amount)} QUILL.`;
    copy(base() + '#e=' + env, `Tip sent. Sealed link copied: send it to ${c.name} over any app.`);
  } catch (e) { st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#tip-list').addEventListener('click', (e) => { const x = (data.tips || []).find((t) => t.id === e.target.dataset.tipcopy); if (x) copy(base() + '#e=' + x.env, 'Sealed tip link copied.'); });

// ---------------- notary ----------------
let ntHash = null, ntName = '', nvHash = null, ntTx = null;
const kb = (n) => n < 1024 ? `${n} bytes` : n < 1e6 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1e6).toFixed(1)} MB`;
const eth = (wei) => { const n = Number(wei) / 1e18; return n < 1e-6 ? n.toExponential(1) : n.toPrecision(2); };
function dropZone(zone, input) {
  zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', (e) => { e.preventDefault(); zone.classList.remove('over'); if (e.dataTransfer.files[0]) { input.files = e.dataTransfer.files; input.dispatchEvent(new Event('change')); } });
}
dropZone($('#nt-drop'), $('#nt-file')); dropZone($('#nv-drop'), $('#nv-file'));
$('#nt-file').addEventListener('change', async (e) => {
  const f = e.target.files[0]; if (!f) return;
  ntHash = null; $('#nt-go').disabled = true; $('#nt-cert').classList.add('hide'); $('#nt-status').textContent = '';
  $('#nt-name').textContent = `${f.name} · ${kb(f.size)}`; $('#nt-hash').textContent = 'Hashing on this device…';
  try { ntHash = await N.hashFile(f); ntName = f.name; $('#nt-hash').textContent = 'SHA-256 ' + ntHash; $('#nt-go').disabled = false; }
  catch (err) { $('#nt-hash').textContent = ''; toast(err.message); }
});
$('#nt-go').addEventListener('click', async () => {
  const b = $('#nt-go'), st = $('#nt-status'); b.disabled = true;
  try {
    st.textContent = 'Preparing and simulating on Robinhood Chain…';
    const p = await N.prepare(ntHash);
    if (!p.enough) throw new Error(`Your wallet needs a little ETH on Robinhood Chain for the network fee (about ${eth(p.cost)} ETH).`);
    st.textContent = `Simulation passed · network fee about ${eth(p.cost)} ETH. Confirm in your wallet.`;
    const tx = await N.send(p);
    st.textContent = 'Sent. Waiting for a block…';
    const rc = await N.waitReceipt(tx);
    if (rc.status !== '0x1') throw new Error('The transaction failed on chain.');
    const v = await N.verify(ntHash, tx);
    if (!v.ok) throw new Error(v.why);
    ntTx = tx; st.textContent = 'Recorded on Robinhood Chain.';
    $('#nc-name').textContent = ntName; $('#nc-hash').textContent = ntHash; $('#nc-time').textContent = when(v.time);
    $('#nc-block').textContent = nf(v.block); $('#nc-by').textContent = v.by; $('#nc-tx').textContent = tx;
    $('#nt-cert').classList.remove('hide');
    if (me) { (data.notary ||= []).unshift({ id: uid(), name: ntName, hash: ntHash, tx, block: v.block, time: v.time }); await save(); renderNotary(); }
  } catch (e) { st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = !ntHash; }
});
$('#nc-copy').addEventListener('click', () => copy(base() + 'notary#tx=' + ntTx, 'Check link copied. Send it with the file.'));
$('#nv-file').addEventListener('change', async (e) => {
  const f = e.target.files[0]; if (!f) return; nvHash = null;
  $('#nv-name').textContent = `${f.name} · hashing…`;
  try { nvHash = await N.hashFile(f); $('#nv-name').textContent = `${f.name} · ${kb(f.size)}`; } catch (err) { $('#nv-name').textContent = 'Choose the file'; toast(err.message); }
});
$('#nv-go').addEventListener('click', async () => {
  const out = $('#nv-out'), tx = $('#nv-tx').value.trim();
  if (!nvHash) return toast('Choose the file first.');
  if (!N.isTx(tx)) return toast('Paste a transaction hash: 0x and 64 characters.');
  out.className = 'nv-out'; out.textContent = 'Checking Robinhood Chain…';
  try {
    const v = await N.verify(nvHash, tx);
    out.classList.add(v.ok ? 'ok' : 'bad');
    out.innerHTML = v.ok
      ? `<b>Match.</b> This exact file was recorded on ${esc(when(v.time))}, block ${nf(v.block)}, by <span class="mono">${esc(v.by)}</span>.`
      : `<b>No match.</b> ${esc(v.why)}${v.onchain ? `<br><span class="mono">file ${esc(nvHash)}<br>chain ${esc(v.onchain)}</span>` : ''}`;
  } catch (e) { out.classList.add('bad'); out.textContent = e.message; }
});
// ---------------- Status (0.24) ----------------
let stTimer = null, stPq = false;
const stState = (c) => (c.state === 'ok' ? true : c.state === 'bad' ? false : null);
async function stRun() {
  const out = $('#st-out'), b = $('#st-go'); b.disabled = true;
  try {
    const rs = await ST.chainChecks();
    out.innerHTML = rs.map((c) => okLi(stState(c), c.label, c.detail)).join('');
    const bad = rs.filter((c) => c.state === 'bad').length, warn = rs.filter((c) => c.state === 'warn').length;
    $('#st-when').textContent = `${bad ? `${bad} not working` : warn ? `${warn} to look at` : 'All working'} · checked ${new Date().toISOString().slice(11, 19)} UTC`;
  } catch (e) { out.innerHTML = okLi(false, 'Could not run the checks', e.message); }
  finally { b.disabled = false; }
}
function renderStatus() {
  $('#st-ca').innerHTML = ST.CONTRACTS.map((c) => `<p class="vline"><b>${esc(c.name)}</b><br><span class="mono">${esc(c.addr)}</span> <button class="chip" type="button" data-copy="${esc(c.addr)}">Copy</button> <a class="ul" href="${esc(B.CHAIN.explorer)}/address/${esc(c.addr)}" target="_blank" rel="noopener">explorer</a><br><span class="fine">${esc(c.what)}</span></p>`).join('');
  fetch('/build.json', { cache: 'no-store' }).then((r) => r.json()).then((j) => { $('#st-ver').textContent = `This site: Quantaquill ${j.version} · ${Object.keys(j.files).length} files listed with their SHA-256 in /build.json`; }).catch(() => { $('#st-ver').textContent = ''; });
  stRun(); clearInterval(stTimer); stTimer = setInterval(() => { if (!document.hidden) stRun(); }, 60000);
  if (!stPq) { stPq = true; setTimeout(() => { const r = ST.selfTest(); $('#st-pq').innerHTML = r.map((c) => okLi(stState(c), c.label, `${c.detail} · ${c.ms} ms`)).join(''); }, 120); }
}
function stopStatus() { clearInterval(stTimer); stTimer = null; }
$('#st-go').addEventListener('click', stRun);
// ---------------- Quantum Lookup (0.12) ----------------
let bookLive = null;
async function bookCheck() { if (bookLive !== true) bookLive = await B.deployed().catch(() => null); $('#lk-deploy').classList.toggle('hide', bookLive !== false); return bookLive; }
function renderLookup() { bookCheck(); setTimeout(() => $('#lk-in').focus({ preventScroll: true }), 50); }
const txA = (h) => `<a class="ul" href="${esc(B.txLink(h))}" target="_blank" rel="noopener">transaction</a>`;
const kindLabel = (n) => ({ notary: 'Notary', claim: 'Claim', checkin: 'Will check-in' }[n.name] || 'Record ' + n.kind);
const noteLi = (n, who) => `<li><span class="grow"><b>${kindLabel(n)}</b> · <span class="mono">${esc(n.hash.slice(0, 16))}…${esc(n.hash.slice(-6))}</span>${who ? ` · by <span class="mono">${esc(B.short(n.by))}</span>` : ''}${n.legacy ? ' · before 0.12' : ''}<br><span class="mono">${esc(when(n.time))} · block ${nf(n.block)}</span></span>${txA(n.tx)}</li>`;
const linkLabel = { first: 'first key', linked: '✓ signed over by the key before it', wallet: 'published by the wallet only, not signed over', same: 'published again' };
const linkHow = (x) => x.links?.dsa && x.links?.slh ? ' (ML-DSA and its backup key)' : x.links?.slh ? ' (by its backup key, SLH-DSA)' : '';
// 0.25 Quantum Guard: on/off, the change that waits, and changes that did not count
const gWhy = { cancelled: 'cancelled by the key in force', unproven: 'the new key never proved it holds itself within 3 days', reused: 'a key this address used before can’t come back', busy: 'another change was already waiting' };
const left = (t) => { const ms = t - Date.now(); if (ms <= 0) return 'time is up'; const h = Math.ceil(ms / 3600000); return h > 48 ? `${Math.ceil(h / 24)} days left` : `${h} hour${h > 1 ? 's' : ''} left`; };
function guardBlock(g) {
  if (!g || !g.on) return '';
  const p = g.pending;
  const wait = !p ? '' : okLi(p.cancelled ? false : null, p.kind === 'key' ? `New key waiting · ${p.id}` : 'Revoke by the wallet waiting',
    `${p.cancelled ? 'cancelled by the key in force' : p.kind === 'key' ? (p.accepted ? 'proved it holds itself' : 'has not proved it holds itself yet') : 'not signed by the key'} · counts ${when(p.due)}${p.cancelled ? '' : ' · ' + left(p.due)}`)
    + (p.cancelled ? '' : `<p class="fine">Until then, messages are still sealed to the key in force. ${txA(p.tx)}</p>`);
  const bl = g.blocked.length ? `<ul class="list">${g.blocked.slice().reverse().map((b) => `<li><span class="grow"><b>${b.kind === 'key' ? 'Key ' + esc(b.id) : 'Revoke'}</b> · <span class="bad">did not count</span>: ${esc(gWhy[b.why])}<br><span class="mono">${esc(when(b.time))} · block ${nf(b.block)}</span></span>${txA(b.tx)}</li>`).join('')}</ul>` : '';
  return okLi(true, 'Quantum Guard on', `since ${when(g.since.time)} · new keys wait 3 days and must prove themselves`) + wait + (bl ? `<h4>Changes Guard stopped</h4>${bl}` : '');
}
function keyBlock(k) {
  if (!k) return okLi(null, 'No Quantaquill key published', 'This address can’t receive Quantum Messages until it publishes one.');
  const h = k.history, rv = k.revoked;
  const head = rv
    ? okLi(false, 'Key revoked', `fingerprint ${k.id} · revoked ${when(rv.time)}${rv.signed ? ', signed by the key itself' : ', by the wallet only'}`) + '<p class="fine">Nothing can be sealed to this address until it publishes a new key.</p>'
    : okLi(true, 'Published Quantaquill key', `fingerprint ${k.id} · hash key ${k.hashId} · ${when(k.time)} · block ${nf(k.block)}`) + `<p class="fine">Quantum Messages can be sealed to this key. ${txA(k.tx)}</p>`
      + (k.backup ? okLi(true, 'Backup key on chain', `${k.backup.id} · SLH-DSA (FIPS 205) · vouched for by this key · ${when(k.backup.time)}`) : okLi(null, 'No backup key on chain', 'This key rests on ML-DSA alone.'));
  const changes = h.keys.filter((x) => x.linked !== 'first' && x.linked !== 'same'), hashOk = changes.filter((x) => x.links?.slh).length;
  const hashLine = changes.length ? `<p class="fine">If ML-DSA is ever broken: ${hashOk} of ${changes.length} key change${changes.length > 1 ? 's' : ''} still check${changes.length === 1 && hashOk === 1 ? 's' : ''} out with hash signatures alone.</p>` : '';
  const gd = guardBlock(h.guard);
  if (h.keys.length < 2 && !h.revocations) return head + gd;
  const rows = h.keys.slice().reverse().map((x) => `<li><span class="grow"><b class="mono">${esc(x.id)}</b> · ${esc(linkLabel[x.linked] + (x.linked === 'linked' ? linkHow(x) : ''))}${x.backup ? ' · backup key ' + esc(x.backup.id) : ''}${x.revoked ? ` · <span class="bad">revoked ${esc(when(x.revoked.time))}${x.revoked.signed ? ' by the key' : ' by the wallet'}</span>` : ''}<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`).join('');
  return head + `<h4>Key history</h4><ul class="list">${rows}</ul>${hashLine}<p class="fine">Signatures are checked against this history: a message signed with an earlier key counts if it was sent before that key was revoked.</p>${gd}`;
}
const csLabel = { current: '✓ signed with their current key', earlier: '✓ signed with an earlier key of theirs, before they rotated', revoked: '✗ signed after that key was revoked' };
function cosignBlock(c) {
  const rows = c.rows.map((x) => `<li><span class="grow"><b class="mono">${esc(B.short(x.by))}</b> · ${esc(x.status ? csLabel[x.status] : '✗ the signature matches no key this address published')}${x.again ? ' · signed again' : ''}${x.keyId ? ` · key <span class="mono">${esc(x.keyId)}</span>` : ''}<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`).join('');
  return `${okLi(c.valid ? true : false, `Co-signed by ${c.valid} ${c.valid === 1 ? 'signer' : 'signers'}`, 'ML-DSA-65 · checked against each signer’s key history')}<ul class="list">${rows}</ul>`;
}
const agMade = { current: 'made with their current key', earlier: 'made with an earlier key of theirs, before they rotated' };
function agreementBlock(s, mine = null) {
  return s.agreements.map((a, i) => {
    const head = !a.valid
      ? okLi(false, `Agreement ${i + 1} does not check out`, a.creatorStatus === 'revoked' ? 'made after the creator’s key was revoked' : 'the list was changed, or the signature matches no key this address published')
      : okLi(a.complete ? true : null, a.complete ? `Agreement ${i + 1} · Complete` : `Agreement ${i + 1} · ${a.done} of ${a.total} signed`, `set by ${B.short(a.by)} · ${agMade[a.creatorStatus]} · key ${a.keyId}`);
    const bar = a.valid ? `<div class="agbar${a.complete ? ' done' : ''}" role="img" aria-label="${a.done} of ${a.total} signed"><i style="width:${Math.round((a.done / a.total) * 100)}%"></i></div>` : '';
    const rows = a.required.map((x) => `<li><span class="grow"><b class="mono">${esc(B.short(x.addr))}</b>${mine && x.addr === mine ? ' · you' : ''} · ${x.cosign ? `✓ signed${x.cosign.status === 'earlier' ? ' with an earlier key' : ''} · ${esc(when(x.cosign.time))}` : 'waiting'}</span>${x.cosign ? txA(x.cosign.tx) : ''}</li>`).join('');
    const others = a.valid && a.others.length ? `<p class="fine">Also signed, not on this list: ${a.others.map((r) => `<span class="mono">${esc(B.short(r.by))}</span>`).join(', ')}.</p>` : '';
    return `<div class="ag">${head}${bar}${a.valid ? `<ul class="list">${rows}</ul>` : ''}${others}<p class="fine mono">${esc(when(a.time))} · block ${nf(a.block)} ${txA(a.tx)}</p></div>`;
  }).join('');
}
const vcLabel = { current: 'signed with their current key', earlier: 'signed with an earlier key of theirs, before they rotated', revoked: 'signed after that key was revoked' };
// one vouch row; `side` is 'by' (show who wrote it) or 'to' (show who it is about); `wi` adds a Withdraw button
function vouchLi(x, side, wi = null) {
  const who = side === 'to' ? x.to : x.by, off = !x.active;
  const state = !x.valid ? `✗ ${x.by === x.to ? 'about its own address' : x.status ? vcLabel[x.status] : 'does not check out'}` : x.withdrawn ? `withdrawn ${when(x.withdrawn.time)}${x.withdrawn.signed ? ', signed by the key' : ', by the wallet'}` : `✓ ${vcLabel[x.status]}`;
  return `<li><span class="grow"><span class="mono">${side === 'to' ? 'about' : 'by'} <a class="ul" href="/lookup#q=${esc(who)}">${esc(B.short(who))}</a> · ${esc(when(x.time))}</span><p class="vq${off ? ' off' : ''}">“${esc(x.text)}”</p><span class="mono">${esc(state)}${x.keyId ? ` · key ${esc(x.keyId)}` : ''}</span></span>${wi !== null && x.active ? `<button type="button" data-vw="${wi}">Withdraw</button>` : txA(x.tx)}</li>`;
}
function vouchBlock(v) {
  if (!v || !v.rows.length) return '<p class="fine">No vouches for this address yet.</p>';
  return `<p>${v.active ? `Vouched for by ${nf(v.active)} address${v.active > 1 ? 'es' : ''}.` : 'No vouch for this address is in force.'} Each statement is checked against the key history of the address that wrote it.</p><ul class="list">${v.rows.slice().reverse().map((x) => vouchLi(x, 'by')).join('')}</ul>`;
}
const wtLabel = { current: '✓ signed with their current key', earlier: '✓ signed with an earlier key of theirs, before they rotated', revoked: '✗ signed after that key was revoked' };
// witness records of one file; `offline` is the result of checking a .qqw on its own, if one was given
function witnessBlock(s, offline = null) {
  const rows = s.rows.map((x) => `<li><span class="grow"><b class="mono">${esc(B.short(x.by))}</b> · ${esc(x.status ? wtLabel[x.status] : '✗ the signature matches no key this address published')}${x.keyId ? ` · key <span class="mono">${esc(x.keyId)}</span>` : ''}<br>${x.slhOk === true ? '✓ SLH-DSA signature from the .qqw matches this record and their key' : x.slhOk === false ? '✗ the SLH-DSA signature in the .qqw does not check out' : 'SLH-DSA: add the .qqw proof to check it'}<br><span class="mono">signed ${esc(when(x.t))} (their device clock)${x.ahead ? ' · ✗ later than the block, so that clock was wrong' : ''}<br>on chain ${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`).join('');
  const head = s.rows.length ? okLi(s.valid ? true : false, s.valid ? `Witnessed by ${s.valid} ${s.valid === 1 ? 'signer' : 'signers'}` : 'No witness record that checks out', 'ML-DSA-65 on chain · checked against each signer’s key history') : '';
  const off = offline ? okLi(offline.ok, offline.ok ? 'The .qqw proof checks out on its own' : 'The .qqw proof does not check out', offline.fileOk === false ? 'this is not the photo that was signed, or it has changed' : `${offline.dsaOk ? '✓' : '✗'} ML-DSA-65 · ${offline.slhOk ? '✓' : '✗'} SLH-DSA · key ${offline.id} · signed ${when(offline.t)} (device clock)`) : '';
  return off + head + (s.rows.length ? `<ul class="list">${rows}</ul>` : '');
}
function lkRender(r) {
  if (r.type === 'address') {
    return `<div class="lk-res"><p class="mono note">${esc(r.addr)}</p>${r.agent ? agentLine(r.agent) : ''}${keyBlock(r.key)}
      <h4>Records</h4>${r.notes.length ? `<ul class="list">${r.notes.map((n) => noteLi(n)).join('')}</ul>` : '<p class="fine">No notary or claim records from this address on QuillBook.</p>'}
      <h4>Messages</h4><p>${nf(r.received)} received · ${nf(r.sent)} sent${r.cosigned ? ` · ${nf(r.cosigned)} file${r.cosigned > 1 ? 's' : ''} co-signed` : ''}${r.receiptsGiven ? ` · ${nf(r.receiptsGiven)} receipt${r.receiptsGiven > 1 ? 's' : ''} given` : ''}${r.agreements ? ` · ${nf(r.agreements)} agreement${r.agreements > 1 ? 's' : ''} made` : ''}${r.witnessed ? ` · ${nf(r.witnessed)} photo${r.witnessed > 1 ? 's' : ''} witnessed` : ''}. The words are sealed; only who and when are public. ${r.key ? `<a class="ul" href="/messages#to=${esc(r.addr)}">Write to this address</a>` : ''}</p>
      <h4>Vouches</h4>${vouchBlock(r.vouch)}<p class="fine"><button class="ul" type="button" data-vfor="${esc(r.addr)}">Vouch for this address</button></p></div>`;
  }
  if (r.type === 'hash') {
    const cs = (r.witness && r.witness.rows.length ? witnessBlock(r.witness) : '') + (r.agree && r.agree.agreements.length ? agreementBlock(r.agree) : '') + (r.cosign && r.cosign.rows.length ? cosignBlock(r.cosign) : '');
    if (!r.notes.length && cs) return `<div class="lk-res"><p class="mono note">${esc(r.hash)}</p>${cs}</div>`;
    return r.notes.length
      ? `<div class="lk-res">${okLi(true, `Recorded ${r.notes.length === 1 ? 'once' : r.notes.length + ' times'}`, r.hash)}<ul class="list">${r.notes.map((n) => noteLi(n, true)).join('')}</ul>${cs}</div>`
      : `<div class="lk-res">${okLi(null, 'No record of this hash on QuillBook', r.hash)}<p class="fine">Records made before 0.12 don’t show up by hash. If you have the transaction hash, paste that instead.</p></div>`;
  }
  const rows = r.records.map((x) => x.type === 'note' ? noteLi(x, true)
    : x.type === 'rotate' ? `<li><span class="grow"><b>Key rotation</b> · <span class="mono">${esc(B.short(x.owner))}</span> · old key signs over to a new one<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'backup' ? `<li><span class="grow"><b>Backup key</b> · <span class="mono">${esc(B.short(x.owner))}</span> · ${esc(x.id)} signs for itself (SLH-DSA)<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'endorse' ? `<li><span class="grow"><b>Backup key vouched for</b> · <span class="mono">${esc(B.short(x.owner))}</span> · the key vouches for ${esc(x.id)} (ML-DSA)<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'rotate2' ? `<li><span class="grow"><b>Key rotation, backup key</b> · <span class="mono">${esc(B.short(x.owner))}</span> · the old key’s backup key signs over to a new key (SLH-DSA)<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'guard' ? `<li><span class="grow"><b>Quantum Guard turned on</b> · <span class="mono">${esc(B.short(x.owner))}</span> · signed by the key (ML-DSA)<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'accept' ? `<li><span class="grow"><b>Guard: new key proves itself</b> · <span class="mono">${esc(B.short(x.owner))}</span> · signed by the new key (ML-DSA)<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'cancel' ? `<li><span class="grow"><b>Guard: waiting change cancelled</b> · <span class="mono">${esc(B.short(x.owner))}</span> · ${x.mode === 2 ? 'signed by the backup key (SLH-DSA)' : 'signed by the key in force (ML-DSA)'}<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'revoke' ? `<li><span class="grow"><b>Key revoked</b> · <span class="mono">${esc(B.short(x.owner))}</span> · ${x.signed ? 'signed by the key' : 'by the wallet only'}<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'key' ? `<li><span class="grow"><b>Key</b> · ${x.valid ? 'fingerprint ' + esc(x.id) : 'proof does not check out'} · <span class="mono">${esc(B.short(x.owner))}</span><br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'cosign' ? `<li><span class="grow"><b>Co-sign</b> · by <span class="mono">${esc(B.short(x.from))}</span>${x.hash ? ` · file <a class="ul mono" href="/lookup#q=${esc(x.hash)}">${esc(x.hash.slice(0, 16))}…</a>` : ''}<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'vouch' ? `<li><span class="grow"><b>${x.v?.kind === 'withdraw' ? 'Vouch withdrawn' : 'Vouch'}</b> · <span class="mono">${esc(B.short(x.from))} → ${esc(B.short(x.to))}</span>${x.v?.kind === 'vouch' ? `<br>“${esc(x.v.text)}”` : ''}<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'witness' ? `<li><span class="grow"><b>Witness</b> · by <span class="mono">${esc(B.short(x.from))}</span>${x.w ? ` · photo <a class="ul mono" href="/lookup#q=${esc(x.w.hash)}">${esc(x.w.hash.slice(0, 16))}…</a> · signed ${esc(when(x.w.t))} (device clock)` : ''}<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'agreement' ? `<li><span class="grow"><b>Agreement</b> · set by <span class="mono">${esc(B.short(x.from))}</span>${x.a ? ` · ${x.a.signers.length} signer${x.a.signers.length > 1 ? 's' : ''} · file <a class="ul mono" href="/lookup#q=${esc(x.a.hash)}">${esc(x.a.hash.slice(0, 16))}…</a>` : ''}<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'agent' ? `<li><span class="grow"><b>${x.g?.kind === 'retire' ? 'Agent retired' : 'Agent profile'}</b> · <span class="mono">${esc(B.short(x.from))}</span>${x.g?.kind === 'profile' ? ` · “${esc(x.g.profile.name)}”` : ''} · <a class="ul" href="/lookup#q=${esc(x.from)}">check it</a><br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : x.type === 'receipt' ? `<li><span class="grow"><b>Receipt</b>${x.r ? ' · ' + esc(x.r.status) : ''} · <span class="mono">${esc(B.short(x.from))} → ${esc(B.short(x.to))}</span>${x.r ? ` · for message <a class="ul mono" href="/lookup#q=${esc(x.r.tx)}">${esc(x.r.tx.slice(0, 12))}…</a>` : ''}<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span></span>${txA(x.tx)}</li>`
    : `<li><span class="grow"><b>Message</b> · <span class="mono">${esc(B.short(x.from))} → ${esc(B.short(x.to))}</span> · ${nf(x.size)} bytes, sealed<br><span class="mono">${esc(when(x.time))} · block ${nf(x.block)}</span>${(x.receipts || []).map((c) => `<br>${c.valid ? '✓' : '✗'} receipt: ${esc(c.status)} · ${c.valid ? 'signed by the recipient’s ' + esc(c.key) + ' key' : 'does not check out'} · ${esc(when(c.time))}`).join('')}</span>${txA(x.tx)}</li>`).join('');
  return `<div class="lk-res">${okLi(true, 'Quantaquill record', `sent by ${r.from} · block ${nf(r.block)}`)}<ul class="list">${rows}</ul></div>`;
}
async function lkRun(q) {
  const out = $('#lk-out'); q = String(q || '').trim();
  if (!q) return toast('Paste an address, a hash or a transaction first.');
  out.innerHTML = '<p class="mono note">Reading Robinhood Chain…</p>';
  try {
    if ((await bookCheck()) === false && !/^0x[0-9a-fA-F]{64}$/.test(q)) { out.innerHTML = okLi(null, 'QuillBook is not deployed yet', 'There are no QuillBook records to look up. Older records still check by transaction hash.'); return; }
    const r = await B.lookup(q);
    if (r.type === 'address') { r.vouch = await V.vouchesFor(r.addr).catch(() => null); r.agent = await QA.agentOf(r.addr).catch(() => null); }
    if (r.type === 'hash') { r.agree = await AG.agreements(r.hash).catch(() => null); r.cosign = r.agree ? r.agree.cosign : await CS.signers(r.hash).catch(() => null); r.witness = await W.witnesses(r.hash).catch(() => null); }
    if (r.type === 'tx') for (const x of r.records) {
      if (x.type === 'message') x.receipts = await MS.receiptsFor(x).catch(() => []);
      if (x.type === 'cosign') x.hash = CS.readCosign(x.box)?.hash;
      if (x.type === 'receipt') x.r = MS.readReceipt(x.box);
      if (x.type === 'agreement') x.a = AG.readAgreement(x.box);
      if (x.type === 'vouch') x.v = V.readVouch(x.box);
      if (x.type === 'witness') x.w = W.readWitness(x.box);
      if (x.type === 'agent') x.g = QA.readAgent(x.box);
    }
    out.innerHTML = lkRender(r);
  } catch (e) { out.innerHTML = okLi(false, 'Could not look that up', e.message); }
}
$('#lk-go').addEventListener('click', () => lkRun($('#lk-in').value));
$('#lk-in').addEventListener('keydown', (e) => { if (e.key === 'Enter') lkRun($('#lk-in').value); });
dropZone($('#lk-drop'), $('#lk-file'));
$('#lk-file').addEventListener('change', async (e) => {
  const f = e.target.files[0]; if (!f) return;
  $('#lk-name').textContent = `${f.name} · hashing on this device…`;
  try { const h = await N.hashFile(f); $('#lk-name').textContent = `${f.name} · ${kb(f.size)}`; $('#lk-in').value = h; lkRun(h); }
  catch (err) { $('#lk-name').textContent = 'Or drop a file to look up its hash'; toast(err.message); }
});
// One-time deployment of QuillBook: prepare -> simulate -> you sign. The address is fixed by CREATE2.
$('#lk-dep').addEventListener('click', async () => {
  const b = $('#lk-dep'), st = $('#lk-dep-st'); b.disabled = true;
  try {
    const eth = globalThis.ethereum, from = await B.account(eth);
    await B.ensureChain(eth);
    if (await B.deployed()) { bookLive = true; await bookCheck(); st.textContent = 'QuillBook is already deployed.'; return; }
    const tx = { from, ...B.deployTx(BOOK_CODE) };
    st.textContent = 'Simulating the deployment…';
    const at = await B.rpc('eth_call', [tx, 'latest']);
    if (String(at).toLowerCase() !== B.BOOK) throw new Error('The simulation did not land at the expected address, so nothing was sent.');
    const gas = await B.rpc('eth_estimateGas', [tx]), price = await B.rpc('eth_gasPrice', []);
    const g = (BigInt(gas) * 12n) / 10n, gp = (BigInt(price) * 11n) / 10n + 1n;
    st.textContent = `Simulation passed: QuillBook lands at ${B.short(B.BOOK)}. Network fee about ${eth_(g * gp)} ETH. Confirm in your wallet.`;
    const h = await eth.request({ method: 'eth_sendTransaction', params: [{ ...tx, gas: '0x' + g.toString(16), gasPrice: '0x' + gp.toString(16) }] });
    st.textContent = 'Sent. Waiting for a block…';
    const rc = await B.wait(h);
    if (rc.status !== '0x1' || !(await B.deployed())) throw new Error('The deployment did not go through.');
    bookLive = true; await bookCheck(); toast('QuillBook is live.');
    st.textContent = 'QuillBook is live at ' + B.BOOK + '.';
  } catch (e) { st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
const eth_ = (wei) => { const n = Number(wei) / 1e18; return n < 1e-6 ? n.toExponential(1) : n.toPrecision(2); };

// ---------------- Quantum Messages (0.13) ----------------
let msP = null, msTab = 'in', msRows = { in: null, out: null };
function renderMessages() {
  if (!me) return;
  $('#ms-me').textContent = `Your key: ${me.id}`;
  $('#ms-pub').disabled = me.card.length !== 3200;
  if (me.card.length !== 3200) $('#ms-pub-st').innerHTML = okLi(false, 'This key is from before 0.7', 'It has no SLH-DSA key, so it can’t be published. Make a new key on the Keys page.');
}
$('#ms-text').addEventListener('input', () => { $('#ms-count').textContent = `${nf($('#ms-text').value.length)} / 4,000`; msReset(); });
$('#ms-to').addEventListener('input', msReset);
function msReset() { msP = null; $('#ms-sign').classList.add('hide'); $('#ms-sum').innerHTML = ''; }
$('#ms-pub').addEventListener('click', () => publishFlow($('#ms-pub'), $('#ms-pub-st')));
$('#ms-prep').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const b = $('#ms-prep'), st = $('#ms-st'); b.disabled = true; msReset();
  st.className = 'nv-out'; st.textContent = 'Looking up their key and simulating…';
  try {
    msP = await MS.prepareMessage(me, $('#ms-to').value, $('#ms-text').value);
    $('#ms-sum').innerHTML = `<ul class="mv-sum"><li><span>To</span><b class="mono">${esc(msP.to)}</b></li><li><span>Their key</span><b class="mono">${esc(msP.key.id)}</b></li><li><span>Sealed size</span><b>${nf(msP.size)} bytes</b></li><li><span>Network fee</span><b>about ${eth_(msP.cost)} ETH</b></li></ul><p class="fine">If you know them, compare that fingerprint with the one they gave you. The message is sealed to their key and to yours, so you can read it later.</p>`;
    if (!msP.enough) throw new Error('This wallet needs a little more ETH on Robinhood Chain for the network fee.');
    st.textContent = 'Simulation passed. Nothing is sent until you sign.';
    $('#ms-sign').classList.remove('hide');
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#ms-sign').addEventListener('click', async () => {
  if (!msP) return;
  const b = $('#ms-sign'), st = $('#ms-st'); b.disabled = true; st.className = 'nv-out';
  try {
    const h = await B.send(msP);
    st.textContent = 'Sent. Waiting for a block…';
    const rc = await B.wait(h);
    if (rc.status !== '0x1') throw new Error('The transaction failed on chain.');
    st.classList.add('ok'); st.innerHTML = `<b>Delivered.</b> Sealed to ${esc(B.short(msP.to))}. ${txA(h)}`;
    $('#ms-text').value = ''; $('#ms-count').textContent = '0 / 4,000'; msP = null; $('#ms-sign').classList.add('hide'); msRows.out = null;
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
// receipts (0.17): on Sent, what the recipient signed; on Inbox, buttons to send one
function rcBlock(m, i) {
  const rs = m.receipts || [];
  if (msTab === 'out') return rs.length ? rs.map((r) => r.valid ? okLi(true, `Receipt: ${r.status}`, `signed by the recipient’s ${r.key} key · ${when(r.time)}`) : okLi(false, `A receipt that does not check out (${r.status})`, 'not signed by a key the recipient had in force for this exact message')).join('') : '<p class="fine">No receipt yet.</p>';
  const given = rs.filter((r) => r.given).map((r) => r.status);
  const btn = (s, label) => given.includes(s) ? `<span class="mono note">✓ ${label} sent</span>` : `<button class="btn small ghost" type="button" data-rc="${i}" data-st="${s}">${label}</button>`;
  return `<div class="row wrapr rc-row"><span class="fine">Receipt:</span>${btn('opened', 'Opened')}${btn('agreed', 'Agreed')}</div><p class="mono note" id="rc-st-${i}"></p>`;
}
function msDraw() {
  const rows = msRows[msTab], el = $('#ms-list');
  $('#ms-tab-in').classList.toggle('on', msTab === 'in'); $('#ms-tab-out').classList.toggle('on', msTab === 'out');
  if (!rows) { el.innerHTML = ''; return; }
  if (!rows.length) { el.innerHTML = `<p class="fine">${msTab === 'in' ? 'No messages to this address yet.' : 'Nothing sent from this address yet.'}</p>`; return; }
  el.innerHTML = rows.map((m, i) => {
    const head = `<span class="mono">${msTab === 'in' ? 'from ' + esc(B.short(m.from)) : 'to ' + esc(B.short(m.to))} · ${esc(when(m.time))}</span>`;
    if (!m.open) return `<div class="ms-msg locked">${head}<p>Not sealed to your key.</p></div>`;
    const sig = msTab === 'out' ? '' : m.signer === 'current' ? okLi(true, 'Signed with the sender’s current key')
      : m.signer === 'earlier' ? okLi(true, 'Signed with an earlier key of the sender', 'used before they rotated · signer ' + m.signerId)
      : m.signer === 'revoked' ? okLi(false, 'Signed with a key the sender has revoked', 'signer ' + m.signerId)
      : m.hasKey ? okLi(false, 'Signed with a key the sender never published', 'signer ' + m.signerId) : okLi(null, 'The sender has no published key', 'signer ' + m.signerId);
    return `<div class="ms-msg">${head}<p class="ms-text">${esc(m.text)}</p>${sig}${rcBlock(m, i)}${txA(m.tx)}</div>`;
  }).join('');
}
$('#ms-list').addEventListener('click', async (e) => {
  const b = e.target.closest('button[data-rc]'); if (!b || !me) return;
  const i = +b.dataset.rc, s = b.dataset.st, m = msRows.in?.[i], st = $('#rc-st-' + i); if (!m) return;
  if (!confirm(`Send a public receipt saying you ${s} this message? Anyone can see that you ${s} it, never what it says. It is signed with your key and costs a network fee only.`)) return;
  b.disabled = true; st.className = 'mono note';
  try {
    const p = await MS.prepareReceipt(me, m, s);
    const h = await sendStep(p, st, '');
    st.innerHTML = `✓ Receipt sent: ${esc(s)}. ${txA(h)}`;
    m.receipts.push({ status: s, given: true, time: Date.now(), tx: h }); msRows.out = null;
    setTimeout(msDraw, 1500);
  } catch (err) { st.textContent = err.message || 'Cancelled.'; b.disabled = false; }
});
$('#ms-tab-in').addEventListener('click', () => { msTab = 'in'; msDraw(); });
$('#ms-tab-out').addEventListener('click', () => { msTab = 'out'; msDraw(); });
$('#ms-load').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const b = $('#ms-load'); b.disabled = true; $('#ms-list').innerHTML = '<p class="mono note">Reading and opening your messages…</p>';
  try {
    const a = await B.account();
    const [i, o] = await Promise.all([MS.list(me, a), MS.list(me, a, { sent: true })]);
    msRows = { in: i, out: o }; msDraw();
  } catch (e) { $('#ms-list').innerHTML = okLi(false, 'Could not load messages', e.message); }
  finally { b.disabled = false; }
});

// ---------------- Quantum Key Rotation (0.15) ----------------
function renderRot() {
  // the backup key is derived from the seed; making it takes a moment, so it is shown just after the page draws
  $('#bk-id').textContent = 'Your backup key: working it out from your key…';
  guardShow();
  setTimeout(() => { if (me) $('#bk-id').textContent = `Your backup key: ${B.backupKey(me).id} · SLH-DSA-SHA2-128s · from your recovery code`; }, 30);
  const ks = data.oldKeys || [], n = ks.length;
  $('#rot-info').textContent = n ? `This device keeps ${n} earlier key${n > 1 ? 's' : ''} (${ks.map((k) => k.id.slice(0, 9)).join(', ')}) to open what was sealed to ${n > 1 ? 'them' : 'it'}. Last rotation: ${when(ks[n - 1].at)}.` : 'No earlier keys on this device.';
}
async function sendStep(p, st, label) {
  if (!p.enough) throw new Error(`This wallet needs a little ETH on Robinhood Chain for the network fee (about ${eth_(p.cost)} ETH).`);
  st.textContent = `${label} Simulation passed · network fee about ${eth_(p.cost)} ETH. Confirm in your wallet: a QuillBook record, 0 ETH.`;
  const h = await B.send(p);
  st.textContent = `${label} Sent. Waiting for a block…`;
  const rc = await B.wait(h);
  if (rc.status !== '0x1') throw new Error('The transaction failed on chain.');
  return h;
}
// Publish your key, or, if the wallet has one of your earlier keys published, publish the rotation to the new one.
async function publishFlow(b, st) {
  if (!me) return nav('/keys');
  b.disabled = true; st.className = 'nv-out'; st.textContent = 'Connecting your wallet…';
  try {
    const from = await B.account();
    st.textContent = 'Reading the key history of this address…';
    const cur = await B.keyOf(from);
    if (cur && cur.id === me.id && !cur.revoked) { st.classList.add('ok'); st.innerHTML = `<b>Already published.</b> ${esc(B.short(from))} has your key, fingerprint ${esc(me.id)}, since ${esc(when(cur.time))}.`; return; }
    // 0.25 Quantum Guard: a new key waits 3 days, and the new key has to prove it holds itself (accept)
    const g = cur?.history.guard, gOn = !!g?.on && !cur.revoked, w = g?.pending;
    const gWait = (h) => `It counts on <b>${esc(when(w2().due))}</b>, after Guard’s 3 days. Until then people still seal to your old key, and your old key can cancel it. ${txA(h)}`;
    let w2 = () => w;
    if (gOn && w && w.kind === 'key' && w.id === me.id && !w.cancelled) {
      if (w.accepted) { st.classList.add('ok'); st.innerHTML = `<b>Waiting.</b> Your key ${esc(me.id)} is published and proved itself. It counts on ${esc(when(w.due))}.`; return; }
      const h = await sendStep(await MS.prepareAccept(me, { from }), st, 'Last step · your new key proves it holds itself.');
      st.classList.add('ok'); st.innerHTML = `<b>Proof sent.</b> Your key ${esc(me.id)} ${gWait(h)}`; return;
    }
    if (gOn && w && !w.cancelled) throw new Error(`Guard is on and another change is already waiting on ${B.short(from)} (until ${when(w.due)}). Only one change can wait at a time.`);
    if (gOn && cur.history.keys.some((k) => k.id === me.id)) throw new Error('Guard is on, and this key was used on this address before, so it can’t come back. Rotate to a new key.');
    const accept = async (label) => {
      const k2 = await B.keyOf(from); w2 = () => k2.history.guard.pending;
      return sendStep(await MS.prepareAccept(me, { from }), st, label);
    };
    const old = cur && !cur.revoked ? (me.old || []).find((k) => k.id === cur.id) : null;
    if (old) {
      const nh = C.hex(B.cardHash(me.card)), done = cur.history.certs.some((c) => c.from === cur.hash && c.to === nh);
      // 0.24: if the old key has its backup key on chain, that backup key signs the new key over as well
      const withBk = !!cur.backup && B.backupKey(old).id === cur.backup.id, bkDone = (cur.history.certs2 || []).some((c) => c.from === cur.hash && c.to === nh);
      const k0 = withBk ? 3 : 2, n = k0 + (gOn ? 1 : 0);
      if (!done) await sendStep(await MS.prepareRotation(old, me, { from }), st, `Step 1 of ${n} · your old key signs the new one over.`);
      if (withBk && !bkDone) { st.textContent = 'Signing with your old backup key (SLH-DSA), a second or two…'; await sendStep(await MS.prepareBackupRotation(old, me, { from }), st, `Step 2 of ${n} · your old backup key signs the new one over too.`); }
      const h = await sendStep(await MS.prepareKey(me, { from }), st, `Step ${k0} of ${n} · publish the new key.`);
      if (gOn) { const h2 = await accept(`Step ${n} of ${n} · your new key proves it holds itself.`); st.classList.add('ok'); st.innerHTML = `<b>Rotation sent.</b> ${esc(B.short(from))} has new key ${esc(me.id)} waiting, signed over by ${esc(old.id)}${withBk ? ' and by its backup key' : ''}. ${gWait(h2)}`; return; }
      st.classList.add('ok'); st.innerHTML = `<b>Rotated.</b> ${esc(B.short(from))} now has key ${esc(me.id)}, signed over by ${esc(old.id)}${withBk ? ' and by its backup key' : ''}. New messages are sealed to the new key. Next: add a backup key for the new key below. ${txA(h)}`;
      return;
    }
    if (cur && !cur.revoked && !confirm(`${B.short(from)} already has another key published (${cur.id}), and it is not one of yours on this device, so it can't sign over to your key. Publish yours anyway? Lookup will show the change as made by the wallet only.${gOn ? ' Guard is on: your key waits 3 days, and the key in force can cancel it.' : ''}`)) { st.textContent = 'Kept the key that is published.'; return; }
    const h = await sendStep(await MS.prepareKey(me, { from }), st, gOn ? 'Step 1 of 2 · publish your key.' : '');
    if (gOn) { const h2 = await accept('Step 2 of 2 · your key proves it holds itself.'); st.classList.add('ok'); st.innerHTML = `<b>Key sent.</b> Your key ${esc(me.id)} is waiting on ${esc(B.short(from))}. ${gWait(h2)}`; return; }
    st.classList.add('ok'); st.innerHTML = `<b>Key published.</b> Anyone can now write to ${esc(B.short(from))}. Fingerprint ${esc(me.id)}. ${txA(h)}`;
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
}
$('#rot-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const pass = $('#rot-pass').value, st = $('#rot-st'), b = $('#rot-go');
  if (!pass) return toast('Enter your passphrase to rotate.');
  if (!confirm('Make a new key now? You get a new fingerprint and a new recovery code: write it down. Your old recovery code only brings back the old key. This device keeps the old key so old messages and files still open.')) return;
  b.disabled = true; st.className = 'nv-out'; st.textContent = 'Checking your passphrase…';
  try {
    const seed = await C.unlockSeed(await S.get('lock'), pass);
    if (C.hex(seed) !== C.hex(me.seed)) throw new Error('That passphrase belongs to a different key.');
    st.textContent = 'Making and locking the new key…';
    const ns = C.newSeed(), nme = C.identity(ns), oldId = me.id;
    const next = { ...data, oldKeys: [...(data.oldKeys || []), { seed: C.hex(me.seed), id: me.id, at: Date.now() }] };
    const lock = await C.lockSeed(ns, pass), blob = C.aeadSeal(nme.notesKey, C.utf8(JSON.stringify(next)), C.utf8('data'));
    // data sealed to the new key goes in first, then the new lock, then it replaces the old data
    await S.set('data2', C.b64u(blob)); await S.set('lock', lock); await S.set('data', C.b64u(blob)); await S.del('data2');
    data = next; me = nme; lastBlob = blob; loadOld();
    await S.set('card', C.b64u(me.card));
    $('#who').textContent = me.id.slice(0, 9); $('#rot-pass').value = ''; $('#code-box').classList.add('hide');
    renderKeys();
    st.classList.add('ok');
    st.innerHTML = `<b>New key ready:</b> ${esc(me.id)} (was ${esc(oldId)}). Next: open Backup and write down the new recovery code. If your old key is published, press <b>Publish to QuillBook</b> so your old key signs the new one over.`;
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#rot-pub').addEventListener('click', () => publishFlow($('#rot-pub'), $('#rot-st')));
// 0.24 Backup key: two records, prepared and simulated, each signed in your wallet
$('#bk-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const b = $('#bk-go'), st = $('#bk-st'); b.disabled = true; st.className = 'nv-out'; st.textContent = 'Connecting your wallet…';
  try {
    const from = await B.account();
    st.textContent = 'Reading the key history of this address and signing with your backup key (SLH-DSA), a second or two…';
    const p = await MS.prepareBackup(me, { from }), n = p.steps.length;
    let h = null;
    for (const [i, x] of p.steps.entries()) h = await sendStep(x, st, `Step ${i + 1} of ${n} · ${x.step === 'endorse' ? 'your key vouches for the backup key.' : 'the backup key signs for itself.'}`);
    st.classList.add('ok'); st.innerHTML = `<b>Backup key added.</b> Key ${esc(me.id)} on ${esc(B.short(from))} now has backup key ${esc(p.backupId)} on chain. Lookup shows it, and your key history now checks out with hash signatures too. ${h ? txA(h) : ''}`;
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#rev-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const b = $('#rev-go'), st = $('#rot-st'); b.disabled = true; st.className = 'nv-out'; st.textContent = 'Connecting your wallet…';
  try {
    const p = await MS.prepareRevoke(MS.myKeys(me));
    const gw = !p.signed && p.key.history.guard?.on;
    const how = p.signed ? 'It is signed by that key, which this device has.' : 'This device does not have that key, so the revocation rests on your wallet alone, and Lookup will say so.' + (gw ? ' Guard is on, so it waits 3 days and the key can cancel it.' : '');
    if (!confirm(`Revoke key ${p.key.id} on ${B.short(p.owner)}? Nobody will be able to seal new messages to it until a new key is published. ${how}`)) { st.textContent = 'Nothing was revoked.'; return; }
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Revoked.</b> Key ${esc(p.key.id)} on ${esc(B.short(p.owner))} ${gw ? 'will be revoked in 3 days, by the wallet, unless the key cancels it' : 'is marked revoked' + (p.signed ? ', signed by the key itself' : ', by the wallet')}. ${txA(h)}`;
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});

// 0.25 Quantum Guard card: status from the chain (wallet already linked, no prompt), turn on, cancel
async function guardShow(from) {
  const info = $('#gd-info'), go = $('#gd-go'), cx = $('#gd-cancel'), cb = $('#gd-cancel-bk');
  try {
    if (!from) { const eth = globalThis.ethereum; const [a] = eth ? await eth.request({ method: 'eth_accounts' }) : []; from = a && a.toLowerCase(); }
    if (!from) { info.textContent = 'Connect your wallet (Turn on Guard) to see Guard for your address.'; return; }
    const cur = await B.keyOf(from), g = cur?.history.guard, p = g?.pending;
    const mineInForce = !!cur && !cur.revoked && cur.id === me?.id;
    go.classList.toggle('hide', !!g?.on);
    const canCancel = !!p && !p.cancelled && mineInForce && Date.now() < p.due;
    cx.classList.toggle('hide', !canCancel);
    cb.classList.toggle('hide', !canCancel || !cur.backup || B.backupKey(me).id !== cur.backup.id);
    if (!g?.on) { info.textContent = cur ? `Guard is off for ${B.short(from)}.` : `${B.short(from)} has no key published yet. Publish it first.`; return; }
    info.innerHTML = `<b>Guard is on</b> for ${esc(B.short(from))} since ${esc(when(g.since.time))}.` + (p ? ` ${p.kind === 'key' ? `New key ${esc(p.id)}${p.id === me?.id ? ' (this device)' : ''}` : 'A revoke by the wallet alone'} is waiting until ${esc(when(p.due))} (${esc(left(p.due))})${p.cancelled ? ', cancelled' : p.kind === 'key' ? (p.accepted ? ', proved itself' : ', not proved yet') : ''}.${canCancel && p.id !== me?.id ? ' <b>If you did not make this change, cancel it now.</b>' : ''}` : ' Nothing is waiting.')
      + (g.blocked.length ? ` ${g.blocked.length} change${g.blocked.length > 1 ? 's' : ''} did not count; see Lookup.` : '');
  } catch (e) { info.textContent = 'Could not read Guard: ' + (e.message || 'error'); }
}
$('#gd-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const b = $('#gd-go'), st = $('#gd-st'); b.disabled = true; st.className = 'nv-out'; st.textContent = 'Connecting your wallet…';
  try {
    const from = await B.account();
    st.textContent = 'Reading the key history of this address…';
    const p = await MS.prepareGuard(me, { from });
    if (!confirm('Turn on Quantum Guard? From now on a new key on this address waits 3 days, and your key in force can cancel it. Guard can’t be turned off.')) { st.textContent = 'Guard was not turned on.'; return; }
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Guard is on.</b> Key changes on ${esc(B.short(from))} now wait 3 days and can be cancelled by key ${esc(me.id)}. ${txA(h)}`;
    guardShow(from);
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
async function guardCancel(backup) {
  if (!me) return nav('/keys');
  const b = $(backup ? '#gd-cancel-bk' : '#gd-cancel'), st = $('#gd-st'); b.disabled = true; st.className = 'nv-out'; st.textContent = 'Connecting your wallet…';
  try {
    const from = await B.account();
    st.textContent = backup ? 'Signing with your backup key (SLH-DSA), a second or two…' : 'Reading the key history of this address…';
    const p = await MS.prepareCancel(me, { from, backup });
    const what = p.pending.kind === 'key' ? `the new key ${p.pending.id}` : 'the revoke by the wallet';
    if (!confirm(`Cancel ${what} waiting on ${B.short(from)}? It will never count. Your key ${me.id} stays in force.`)) { st.textContent = 'Nothing was cancelled.'; return; }
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Cancelled.</b> ${esc(what)} will not count. Key ${esc(me.id)} stays in force on ${esc(B.short(from))}. ${txA(h)}`;
    guardShow(from);
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
}
$('#gd-cancel').addEventListener('click', () => guardCancel(false));
$('#gd-cancel-bk').addEventListener('click', () => guardCancel(true));

// ---------------- Quantum Co-sign (0.16) ----------------
let csHash = null;
dropZone($('#cs-drop'), $('#cs-file'));
async function csShow() {
  const out = $('#cs-out'); if (!csHash) { out.innerHTML = ''; return; }
  out.innerHTML = '<p class="mono note">Reading co-signers from Robinhood Chain…</p>';
  try { const c = await CS.signers(csHash); out.innerHTML = c.rows.length ? cosignBlock(c) : okLi(null, 'No co-signers yet', 'Be the first: co-sign it, then send the file and the check link to the others.'); }
  catch (e) { out.innerHTML = okLi(false, 'Could not read co-signers', e.message); }
}
$('#cs-file').addEventListener('change', async (e) => {
  const f = e.target.files[0]; if (!f) return; csHash = null; $('#cs-go').disabled = true; $('#cs-link').classList.add('hide'); $('#cs-st').textContent = '';
  $('#cs-name').textContent = `${f.name} · hashing on this device…`;
  try { csHash = await N.hashFile(f); $('#cs-name').textContent = `${f.name} · ${kb(f.size)}`; $('#cs-hash').textContent = 'SHA-256 ' + csHash; $('#cs-go').disabled = false; $('#cs-link').classList.remove('hide'); csShow(); }
  catch (err) { $('#cs-name').textContent = 'Choose a file or drop it here'; toast(err.message); }
});
$('#cs-link').addEventListener('click', () => copy(base() + 'lookup#q=' + csHash, 'Check link copied. Anyone with it sees the co-signers.'));
$('#cs-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  if (!csHash) return;
  const b = $('#cs-go'), st = $('#cs-st'); b.disabled = true; st.className = 'nv-out'; st.textContent = 'Connecting your wallet…';
  try {
    st.textContent = 'Checking your published key and simulating…';
    const p = await CS.prepareCosign(me, csHash);
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Co-signed.</b> ${esc(B.short(p.owner))} signed this file with key ${esc(me.id)}. ${txA(h)}`;
    csShow();
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
// ---------------- Quantum Agreements (0.18) ----------------
let agHash = null, agMe = null;
dropZone($('#ag-drop'), $('#ag-file'));
async function agShow() {
  const out = $('#ag-out'); if (!agHash) { out.innerHTML = ''; return; }
  out.innerHTML = '<p class="mono note">Reading agreements from Robinhood Chain…</p>';
  try {
    const s = await AG.agreements(agHash);
    out.innerHTML = s.agreements.length ? agreementBlock(s, agMe) : okLi(null, 'No agreement for this file yet', s.cosign.valid ? `Co-signed by ${s.cosign.valid} so far, with no signer list. Add the signers and create one.` : 'List the signers and create one, then send the file and the check link to them.');
  } catch (e) { out.innerHTML = okLi(false, 'Could not read agreements', e.message); }
}
$('#ag-file').addEventListener('change', async (e) => {
  const f = e.target.files[0]; if (!f) return; agHash = null; $('#ag-go').disabled = $('#ag-sign').disabled = true; $('#ag-link').classList.add('hide'); $('#ag-st').textContent = '';
  $('#ag-name').textContent = `${f.name} · hashing on this device…`;
  try { agHash = await N.hashFile(f); $('#ag-name').textContent = `${f.name} · ${kb(f.size)}`; $('#ag-hash').textContent = 'SHA-256 ' + agHash; $('#ag-go').disabled = $('#ag-sign').disabled = false; $('#ag-link').classList.remove('hide'); agShow(); }
  catch (err) { $('#ag-name').textContent = 'Choose a file or drop it here'; toast(err.message); }
});
$('#ag-link').addEventListener('click', () => copy(base() + 'lookup#q=' + agHash, 'Check link copied. Anyone with it sees the agreement and who signed.'));
$('#ag-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  if (!agHash) return;
  const b = $('#ag-go'), st = $('#ag-st'); b.disabled = true; st.className = 'nv-out';
  try {
    const list = AG.parseSigners($('#ag-to').value);
    st.textContent = 'Checking your published key and simulating…';
    const p = await AG.prepareAgreement(me, agHash, list);
    agMe = p.owner;
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Agreement created.</b> ${p.signers.length} signer${p.signers.length > 1 ? 's' : ''} named by ${esc(B.short(p.owner))}, signed with key ${esc(me.id)}. Send them the file and the check link. ${txA(h)}`;
    agShow();
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#ag-sign').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  if (!agHash) return;
  const b = $('#ag-sign'), st = $('#ag-st'); b.disabled = true; st.className = 'nv-out';
  try {
    st.textContent = 'Checking your published key and simulating…';
    const p = await CS.prepareCosign(me, agHash);
    agMe = p.owner;
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Co-signed.</b> ${esc(B.short(p.owner))} signed this file with key ${esc(me.id)}. ${txA(h)}`;
    agShow();
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
// ---------------- Quantum Witness (0.20) ----------------
let wt = null; // { proof, hash, t, name, size }
let wtUrl = null;
function wtNeed() { $('#wt-need').classList.toggle('hide', !!(me && me.hashSk)); }
async function wtTake(f) {
  const t = Date.now(); // the moment it reached this page
  if (!f) return;
  wt = null; $('#wt-go').disabled = $('#wt-save').disabled = true; $('#wt-link').classList.add('hide');
  const st = $('#wt-st'); st.className = 'nv-out'; st.textContent = '';
  if (wtUrl) URL.revokeObjectURL(wtUrl); wtUrl = null;
  if (/\.qqw$/i.test(f.name)) { // a proof signed earlier (here or with quill witness --sign): record it as it is
    $('#wt-img').classList.add('hide'); $('#wt-prev').classList.remove('hide'); $('#wt-name').textContent = `${f.name} · ${kb(f.size)}`;
    try {
      const proof = await readFile(f), r = W.readProof(proof), c = W.checkProof(proof);
      if (!c.dsaOk || !c.slhOk) throw new Error('This .qqw proof does not check out, so it can’t be recorded.');
      wt = { proof, hash: r.hash, t: r.t, id: r.id, name: r.name, size: r.size };
      $('#wt-meta').innerHTML = `✓ Proof for ${esc(r.name)} · signed ${esc(when(r.t))}<br>key ${esc(r.id)}<br>SHA-256 ${esc(r.hash)}`;
      $('#wt-go').disabled = false; $('#wt-link').classList.remove('hide');
    } catch (err) { $('#wt-meta').textContent = err.message; }
    return;
  }
  const isImg = /^image\//.test(f.type);
  if (isImg) { wtUrl = URL.createObjectURL(f); $('#wt-img').src = wtUrl; }
  $('#wt-img').classList.toggle('hide', !isImg); $('#wt-prev').classList.remove('hide');
  $('#wt-name').textContent = `${f.name} · ${kb(f.size)}`;
  $('#wt-meta').textContent = 'Reading the file…';
  try {
    const bytes = await readFile(f);
    if (!me || !me.hashSk) { $('#wt-meta').innerHTML = `SHA-256 ${esc(W.fileHash(bytes))}<br>Not signed: unlock your key first.`; wtNeed(); return; }
    $('#wt-meta').textContent = 'Signing with ML-DSA-65 and SLH-DSA on this device…'; await tick();
    const t0 = performance.now(), w = W.witness(me, bytes, { name: f.name, t }), ms = performance.now() - t0;
    wt = { ...w, name: F.safeName(f.name), size: bytes.length };
    $('#wt-meta').innerHTML = `✓ Signed twice in ${ms.toFixed(0)} ms · ${esc(when(t))}<br>key ${esc(me.id)}<br>SHA-256 ${esc(w.hash)}`;
    $('#wt-go').disabled = $('#wt-save').disabled = false; $('#wt-link').classList.remove('hide');
    st.textContent = 'Save the .qqw proof now: the SLH-DSA signature lives only in that file. Then record it on chain.';
  } catch (err) { $('#wt-meta').textContent = err.message; }
}
$('#wt-cam').addEventListener('change', (e) => wtTake(e.target.files[0]));
dropZone($('#wt-drop'), $('#wt-file'));
$('#wt-file').addEventListener('change', (e) => wtTake(e.target.files[0]));
$('#wt-save').addEventListener('click', () => { if (!wt) return; const n = wt.name + W.EXT; saveBytes(wt.proof, n); $('#wt-st').textContent = `Saved ${n} (${kb(wt.proof.length)}). Keep it next to the photo.`; });
$('#wt-link').addEventListener('click', () => wt && copy(base() + 'lookup#q=' + wt.hash, 'Check link copied. Anyone with it sees the witness record.'));
$('#wt-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  if (!wt) return;
  const b = $('#wt-go'), st = $('#wt-st'); b.disabled = true; st.className = 'nv-out';
  try {
    st.textContent = 'Checking your published key and simulating…';
    const p = await W.prepareWitness(me, wt.proof);
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Recorded.</b> ${esc(B.short(p.owner))} witnessed this photo with key ${esc(me.id)}, signed ${esc(when(p.t))}. ${txA(h)}`;
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
let wcFile = null, wcProof = null;
dropZone($('#wc-fdrop'), $('#wc-file')); dropZone($('#wc-pdrop'), $('#wc-proof'));
async function wcRun() {
  const out = $('#wc-out'); if (!wcFile) { out.innerHTML = ''; return; }
  out.innerHTML = '<p class="mono note">Hashing on this device, then reading Robinhood Chain…</p>';
  try {
    const bytes = await readFile(wcFile), h = W.fileHash(bytes);
    let off = null; if (wcProof) off = W.checkProof(wcProof, bytes);
    const s = await W.witnesses(h, fetch, off && off.fileOk ? wcProof : null);
    out.innerHTML = witnessBlock(s, off) + (s.rows.length ? '' : okLi(null, 'No witness record of this photo on chain', h));
  } catch (e) { out.innerHTML = okLi(false, 'Could not check', e.message); }
}
$('#wc-file').addEventListener('change', (e) => { wcFile = e.target.files[0] || null; $('#wc-fname').textContent = wcFile ? `${wcFile.name} · ${kb(wcFile.size)}` : '1 · The photo'; wcRun(); });
$('#wc-proof').addEventListener('change', async (e) => { const f = e.target.files[0]; wcProof = f ? await readFile(f) : null; $('#wc-pname').textContent = f ? f.name : '2 · Its .qqw proof (optional, checks SLH-DSA too)'; wcRun(); });
// ---------------- Quantum Release (0.21) ----------------
let rlEntries = null, rl = null; // rl: { sums, proof, hash, t, id, files }
function rlNeed() { $('#rl-need').classList.toggle('hide', !!(me && me.hashSk)); $('#rl-sign').disabled = !rlEntries || !me || !me.hashSk; }
dropZone($('#rl-drop'), $('#rl-files')); dropZone($('#rc-drop'), $('#rc-files'));
$('#rl-files').addEventListener('change', async (e) => {
  const fs = [...e.target.files]; rl = null; rlEntries = null; $('#rl-save').disabled = $('#rl-go').disabled = true;
  const st = $('#rl-st'); st.className = 'nv-out'; st.textContent = '';
  if (!fs.length) { $('#rl-name').textContent = 'Choose the release files, or drop them here'; $('#rl-meta').textContent = ''; return rlNeed(); }
  $('#rl-name').textContent = `${fs.length} file${fs.length > 1 ? 's' : ''} · ${kb(fs.reduce((n, f) => n + f.size, 0))}`;
  $('#rl-meta').textContent = 'Hashing on this device…';
  try {
    const list = [];
    for (const f of fs) { if (f.name === R.SUMS || f.name === R.PROOF || f.name === R.SUMS_TXT) continue; list.push({ name: R.cleanName(f.name), hash: W.fileHash(await readFile(f)) }); await tick(); }
    R.makeSums(list); rlEntries = list;
    $('#rl-meta').innerHTML = list.map((x) => `${esc(x.hash.slice(0, 16))}…  ${esc(x.name)}`).join('<br>');
  } catch (err) { $('#rl-meta').textContent = err.message; }
  rlNeed();
});
$('#rl-sign').addEventListener('click', async () => {
  if (!me || !me.hashSk || !rlEntries) return;
  const st = $('#rl-st'); st.className = 'nv-out'; st.textContent = 'Signing with ML-DSA-65 and SLH-DSA on this device…'; await tick();
  try {
    rl = R.signRelease(me, rlEntries, { project: $('#rl-proj').value, version: $('#rl-ver').value });
    st.classList.add('ok'); st.innerHTML = `<b>Signed ${rl.files.length} file${rl.files.length > 1 ? 's' : ''}</b> with key ${esc(me.id)} · ${esc(when(rl.t))}. Save QUILLSUMS and QUILLSUMS.qqw and publish them next to the files. Tell people your fingerprint, ${esc(me.id)}, so they can pin it.`;
    $('#rl-save').disabled = $('#rl-go').disabled = false;
  } catch (err) { st.classList.add('bad'); st.textContent = err.message; }
});
$('#rl-save').addEventListener('click', () => { if (!rl) return; saveBytes(rl.sums, R.SUMS); setTimeout(() => saveBytes(rl.proof, R.PROOF), 400); });
$('#rl-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  if (!rl) return;
  const b = $('#rl-go'), st = $('#rl-st'); b.disabled = true; st.className = 'nv-out';
  try {
    st.textContent = 'Checking your published key and simulating…';
    const p = await R.prepareRelease(me, rl.proof);
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Recorded.</b> ${esc(B.short(p.owner))} recorded this release with key ${esc(me.id)}. ${txA(h)}`;
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
let rcFiles = [];
async function rcRun() {
  const out = $('#rc-out');
  if (!rcFiles.length) { out.innerHTML = ''; return; }
  const sf = rcFiles.find((f) => f.name === R.SUMS) || rcFiles.find((f) => f.name === R.SUMS_TXT), pf = rcFiles.find((f) => f.name === R.PROOF);
  if (!sf || !pf) { out.innerHTML = okLi(null, `Add ${!sf ? R.SUMS : R.PROOF} too`, 'Drop QUILLSUMS, QUILLSUMS.qqw and the release files together.'); return; }
  out.innerHTML = '<p class="mono note">Hashing on this device…</p>';
  try {
    const sums = await readFile(sf), proof = await readFile(pf), have = {};
    for (const f of rcFiles) if (f !== sf && f !== pf) { have[f.name] = W.fileHash(await readFile(f)); await tick(); }
    const key = $('#rc-key').value.trim(), c = R.checkRelease(sums, proof, have, { key: key || undefined });
    let h = okLi(c.ok, c.ok ? 'Release checks out' : 'Release does not check out', `${[c.project, c.version].filter(Boolean).join(' ') || 'release'} · ${c.files.length} files · signed ${when(c.t)} (signer’s clock)`);
    h += okLi(c.dsaOk && c.slhOk, 'Both post-quantum signatures', `ML-DSA-65 ${c.dsaOk ? '✓' : '✗'} · SLH-DSA ${c.slhOk ? '✓' : '✗'}`);
    if (!c.proofOk) h += okLi(false, 'The .qqw proof is not for this QUILLSUMS');
    h += c.keyOk === true ? okLi(true, 'Signed by the key you pinned', c.id) : c.keyOk === false ? okLi(false, 'Not the key you pinned', `signed by ${c.id}`) : okLi(null, 'No key pinned: paste the project’s fingerprint to require it', `signed by ${c.id}`);
    for (const f of c.files) h += okLi(f.state === 'ok', f.name, f.state === 'ok' ? 'unchanged' : f.state);
    out.innerHTML = h + '<p class="mono note">Reading Robinhood Chain…</p>';
    const s = await R.releaseRecords(sums, proof).catch(() => null);
    out.innerHTML = h + (!s ? okLi(null, 'Could not read the chain') : s.recorded ? okLi(true, `Recorded on chain by ${s.by.map(B.short).join(', ')}`, 'same key and signing, checked against the key history') : okLi(null, 'Not recorded on chain with this key and signing'));
  } catch (e) { out.innerHTML = okLi(false, 'Could not check', e.message); }
}
$('#rc-files').addEventListener('change', (e) => { rcFiles = [...e.target.files]; $('#rc-name').textContent = rcFiles.length ? `${rcFiles.length} file${rcFiles.length > 1 ? 's' : ''}` : 'Drop QUILLSUMS, QUILLSUMS.qqw and the release files together'; rcRun(); });
$('#rc-key').addEventListener('change', rcRun);
// ---------------- Quantum Seal (0.22) ----------------
let tsLast = null;
{ $('#ts-when').value = new Date(Math.floor((Date.now() + 7 * 864e5) / 36e5) * 36e5).toISOString().slice(0, 16); }
const tsMode = () => document.querySelector('input[name="ts-mode"]:checked').value;
const tsCheckPass = (p) => PS.verifyPass(PS.encode(p), { base: ZK });
function tsKeep(seal) {
  tsLast = seal; $('#ts-keep').classList.remove('hide'); $('#ts-code-out').value = seal.code;
  if (me && data) { data.seals = [{ topic: seal.topic, opens: seal.opens, code: seal.code, t: Date.now() }, ...(data.seals || [])].slice(0, 200); save().catch(() => {}); }
}
$('#ts-copy').addEventListener('click', () => tsLast && copy(tsLast.code, 'Opening code copied. Keep it safe.'));
$('#ts-dl').addEventListener('click', () => tsLast && saveBytes(new TextEncoder().encode(`Quantum Seal opening code\nTopic: ${tsLast.topic}\nOpens: ${new Date(tsLast.opens).toISOString()}\n\n${tsLast.code}\n`), 'quantum-seal-opening.txt', 'text/plain'));
$('#ts-seal').addEventListener('click', async () => {
  const b = $('#ts-seal'), st = $('#ts-st'); st.className = 'nv-out';
  let seal;
  try {
    const opens = Date.parse($('#ts-when').value + ':00Z');
    if (!opens || opens <= Date.now()) throw new Error('Choose an opening time in the future.');
    seal = TS.makeSeal($('#ts-topic').value, $('#ts-text').value, opens);
  } catch (e) { st.classList.add('bad'); st.textContent = e.message; return; }
  b.disabled = true;
  try {
    let p;
    if (tsMode() === 'signed') {
      if (!me) { b.disabled = false; return nav('/keys'); }
      st.textContent = 'Checking your published key and simulating…';
      tsKeep(seal); p = await TS.prepareSigned(me, seal);
    } else {
      st.textContent = 'Sign the pass message in your holder wallet…';
      const { secret, addr } = await zkKey();
      st.textContent = 'Rebuilding the holder group from the chain and making the proof on this device…';
      const r = await PS.makePass({ secret, addr, scope: TS.passScope(seal.topic), message: TS.passMessage(Uint8Array.from(seal.commitment.match(/../g), (h) => parseInt(h, 16)), seal.opens), base: ZK });
      tsKeep(seal);
      st.textContent = `Pass made (one of ${r.size} registered holders). Switch your wallet to the address that should send it, then confirm. Simulating…`;
      p = await TS.prepareHolder(seal, r.pass);
    }
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Sealed.</b> Your answer is fixed and hidden until you open it, after ${esc(when(seal.opens))}. Keep the opening code below. ${txA(h)}`;
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#ts-open').addEventListener('click', async () => {
  const b = $('#ts-open'), st = $('#ts-ost'); st.className = 'nv-out';
  let seal; try { seal = TS.readCode($('#ts-code').value); } catch (e) { st.classList.add('bad'); st.textContent = e.message; return; }
  if (seal.opens > Date.now() && !confirm(`This seal opens ${when(seal.opens)}. Opening it now shows your answer early, and it will not be counted. Open anyway?`)) return;
  b.disabled = true;
  try {
    st.textContent = 'Simulating…';
    const h = await sendStep(await TS.prepareOpen(seal), st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Opened.</b> “${esc(seal.text)}” is now public for “${esc(seal.topic)}”. ${txA(h)}`;
    $('#ts-q').value = seal.topic; tsShow();
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
async function tsShow() {
  const out = $('#ts-out'), q = $('#ts-q').value;
  if (!q.trim()) return toast('Paste a topic first.');
  out.innerHTML = '<p class="mono note">Reading Robinhood Chain and checking every seal…</p>';
  try {
    const r = await TS.sealsFor(q, { checkPass: tsCheckPass });
    if (!r.seals.length) { out.innerHTML = okLi(null, 'No seals for this topic yet', 'Topics are matched exactly, character for character.'); return; }
    let h = okLi(true, `${r.counted} counted seal${r.counted === 1 ? '' : 's'} · ${r.opened} opened · ${r.waiting} still sealed${r.early ? ` · ${r.early} opened early` : ''}`, `topic address ${r.address}`);
    const tally = Object.entries(r.tally).sort((a, b) => b[1] - a[1]);
    if (tally.length) h += '<p class="vline"><b>Opened answers</b><br>' + tally.map(([t, n]) => `<span class="mono">${n} × </span>${esc(t)}`).join('<br>') + '</p>';
    for (const x of r.seals) {
      const who = x.mode === 'signed' ? (x.valid ? `${B.short(x.by)} · key ${x.keyId}` : `${B.short(x.by)} · signature does not check out`) : (x.valid ? `a QUILL holder (one of ${x.holder.size}) · pass ID ${String(x.nullifier).slice(0, 10)}…` : `holder pass does not check out${x.holder?.why ? ': ' + x.holder.why : ''}`);
      const state = !x.opened ? `sealed until ${when(x.opens)}` : x.opened.early ? `opened early: “${x.opened.text}”` : `opened: “${x.opened.text}”`;
      h += okLi(x.counted ? true : x.valid ? null : false, state, `${who}${x.valid && !x.counted ? ' · not counted (another seal by the same author)' : ''} · sealed ${when(x.time)}`);
    }
    out.innerHTML = h;
  } catch (e) { out.innerHTML = okLi(false, 'Could not read the topic', e.message); }
}
$('#ts-show').addEventListener('click', tsShow);
$('#ts-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') tsShow(); });
// ---------------- Quantum Vouch (0.19) ----------------
let vcMine = null;
$('#vc-presets').innerHTML = V.PRESETS.map((t, i) => `<button class="vc-p" type="button" data-vp="${i}">${esc(t)}</button>`).join('');
const vcCount = () => { const n = new TextEncoder().encode($('#vc-text').value.trim()).length; $('#vc-n').textContent = n ? `${n} / ${V.MAX_TEXT} bytes` : ''; };
$('#vc-text').addEventListener('input', vcCount);
$('#vc-presets').addEventListener('click', (e) => { const b = e.target.closest('[data-vp]'); if (!b) return; $('#vc-text').value = V.PRESETS[+b.dataset.vp]; vcCount(); });
$('#lk-out').addEventListener('click', (e) => { const b = e.target.closest('[data-vfor]'); if (!b) return; $('#vc-to').value = b.dataset.vfor; $('#vc-card').scrollIntoView({ behavior: 'smooth', block: 'start' }); setTimeout(() => $('#vc-text').focus(), 500); });
async function vcList(addr) {
  const out = $('#vc-out'); out.innerHTML = '<p class="mono note">Reading your vouches from Robinhood Chain…</p>';
  try {
    vcMine = await V.vouchesBy(addr);
    out.innerHTML = vcMine.rows.length ? `<h4>Vouches from ${esc(B.short(addr))}</h4><ul class="list">${vcMine.rows.slice().reverse().map((x) => vouchLi(x, 'to', vcMine.rows.indexOf(x))).join('')}</ul>` : okLi(null, 'No vouches from this address yet', '');
  } catch (e) { out.innerHTML = okLi(false, 'Could not read your vouches', e.message); }
}
$('#vc-mine').addEventListener('click', async () => { try { await vcList(await B.account()); } catch (e) { $('#vc-st').className = 'nv-out bad'; $('#vc-st').textContent = e.message || 'Cancelled.'; } });
$('#vc-go').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const b = $('#vc-go'), st = $('#vc-st'); b.disabled = true; st.className = 'nv-out';
  try {
    st.textContent = 'Checking your published key and simulating…';
    const p = await V.prepareVouch(me, $('#vc-to').value, $('#vc-text').value);
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Vouched.</b> ${esc(B.short(p.owner))} vouched for ${esc(B.short(p.to))}, signed with key ${esc(me.id)}. It shows when anyone looks that address up. ${txA(h)}`;
    vcList(p.owner);
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#vc-out').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-vw]'); if (!b || !vcMine) return;
  const row = vcMine.rows[+b.dataset.vw], st = $('#vc-st'); b.disabled = true; st.className = 'nv-out';
  try {
    st.textContent = 'Simulating the withdrawal…';
    const p = await V.prepareWithdraw(me || null, row);
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Withdrawn.</b> Your vouch for ${esc(B.short(p.to))} is marked withdrawn${p.signed ? ', signed by your key' : ', by the wallet'}. ${txA(h)}`;
    vcList(p.owner);
  } catch (err) { st.classList.add('bad'); st.textContent = err.message || 'Cancelled.'; b.disabled = false; }
});
// ---------------- Quantum Agent (0.27) and Agent Key (0.28) ----------------
const safeUrl = (u) => (/^https:\/\//i.test(u || '') ? u : '');
function agentLine(a) {
  const p = a.profile, u = safeUrl(p.url);
  return okLi(a.retired ? null : true, `${a.retired ? 'Retired agent' : 'Registered agent'} · ${p.name}`, `${p.about ? p.about + ' · ' : ''}since ${when(a.since.time)}${a.retired ? ' · retired ' + when(a.retired.time) : ''} · profile signed by ${a.signedBy}`)
    + `<p class="fine">${u ? `<a class="ul" href="${esc(u)}" target="_blank" rel="noopener nofollow">${esc(u)}</a> · ` : ''}${txA(a.updated.tx)}</p>`
    + (a.keys && a.keys.length ? `<p class="fine mono">agent keys: ${a.keys.map((k) => `${esc(k.id)} ${esc(k.status)}${k.status === 'active' ? ' until ' + esc(when(k.end)) : ''}`).join(' · ')}</p>` : '');
}
const agN = () => { const n = new TextEncoder().encode($('#qa-about').value.trim()).length; $('#qa-n').textContent = n ? `${n} / ${QA.LIMIT.about} bytes` : ''; };
$('#qa-about').addEventListener('input', agN);
async function agMine(addr) {
  const st = $('#qa-st'); st.className = 'nv-out'; st.textContent = 'Reading the registry on Robinhood Chain…';
  const a = await QA.agentOf(addr);
  $('#qa-retire').classList.toggle('hide', !a || !!a.retired);
  if (!a) { st.innerHTML = okLi(null, `${B.short(addr)} has no registered agent`, 'Fill in the form and press Register agent.'); return null; }
  st.innerHTML = agentLine(a);
  if (!$('#qa-name').value) { $('#qa-name').value = a.profile.name; $('#qa-url').value = a.profile.url; $('#qa-about').value = a.profile.about; agN(); }
  if (!$('#qa-addr').value) $('#qa-addr').value = addr;
  return a;
}
$('#qa-mine').addEventListener('click', async () => { try { await agMine(await B.account()); } catch (e) { $('#qa-st').className = 'nv-out bad'; $('#qa-st').textContent = e.message || 'Cancelled.'; } });
$('#qa-reg').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const b = $('#qa-reg'), st = $('#qa-st'); b.disabled = true; st.className = 'nv-out';
  try {
    QA.normProfile({ name: $('#qa-name').value, url: $('#qa-url').value, about: $('#qa-about').value });
    st.textContent = 'Checking your published key and simulating…';
    const p = await QA.prepareAgent(me, { name: $('#qa-name').value, url: $('#qa-url').value, about: $('#qa-about').value });
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Registered.</b> ${esc(B.short(p.owner))} is the agent “${esc(p.profile.name)}”, signed with key ${esc(me.id)}. It shows when anyone looks the address up. ${txA(h)}`;
    $('#qa-addr').value = p.owner; $('#qa-retire').classList.remove('hide');
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#qa-retire').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  if (!confirm('Retire this agent? Its old receipts still check out, and you can register again later.')) return;
  const b = $('#qa-retire'), st = $('#qa-st'); b.disabled = true; st.className = 'nv-out';
  try {
    st.textContent = 'Simulating…';
    const p = await QA.prepareRetire(me);
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Retired.</b> The agent of ${esc(B.short(p.owner))} is marked retired. ${txA(h)}`; b.classList.add('hide');
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
let agLast = null, agKey = null, agKeyText = '';
const agSigner = () => agKey || me;
function agStale() {
  if (!agLast) return;
  agLast = null; $('#qa-save').classList.add('hide'); $('#qa-copy').classList.add('hide');
  const st = $('#qa-sst'); st.className = 'nv-out'; st.textContent = 'Changed. Press Sign receipt again to make a new receipt.';
}
['#qa-addr', '#qa-q', '#qa-a', '#qa-src'].forEach((id) => $(id).addEventListener('input', agStale));
['#qa-hash', '#qa-bare'].forEach((id) => $(id).addEventListener('change', agStale));
function agKeyShow() {
  const i = $('#qa-akinfo'); i.className = 'nv-out';
  if (!agKey) { i.innerHTML = ''; return; }
  i.classList.add('ok');
  i.innerHTML = `<b>Signing with agent key ${esc(agKey.id)}</b> of ${esc(B.short(agKey.owner))}${agKey.expires ? ` · expires ${esc(when(agKey.expires))}` : ''}. <a class="ul" href="#" id="qa-akclear">Use my own key</a>`;
  $('#qa-akclear').addEventListener('click', (e) => { e.preventDefault(); agKey = null; agKeyText = ''; $('#qa-akfname').textContent = 'Sign with an agent key file (.qqak.json), or leave empty to use your own key'; $('#qa-akrow').classList.add('hide'); agKeyShow(); agStale(); });
  $('#qa-addr').value = agKey.owner; agStale();
}
async function agKeyLoad(pass = '') {
  const i = $('#qa-akinfo'); i.className = 'nv-out'; i.textContent = pass ? 'Unlocking…' : 'Reading…';
  try { agKey = await QA.loadAgentKey(agKeyText, pass); $('#qa-akrow').classList.add('hide'); $('#qa-akfpass').value = ''; agKeyShow(); }
  catch (e) { agKey = null; i.classList.add('bad'); i.textContent = e.message; }
}
dropZone($('#qa-akdrop'), $('#qa-akfile'));
$('#qa-akfile').addEventListener('change', async (e) => {
  const f = e.target.files[0]; if (!f) return; e.target.value = '';
  if (f.size > 20000) return toast('That file is too large to be an agent key.');
  $('#qa-akfname').textContent = f.name; agKeyText = await f.text(); agKey = null;
  let info; try { info = QA.readAgentKeyFile(agKeyText); } catch (err) { $('#qa-akinfo').className = 'nv-out bad'; $('#qa-akinfo').textContent = err.message; return; }
  if (info.locked) { $('#qa-akrow').classList.remove('hide'); $('#qa-akinfo').className = 'nv-out'; $('#qa-akinfo').textContent = 'This agent key is locked. Give its passphrase.'; $('#qa-akfpass').focus(); }
  else agKeyLoad();
});
$('#qa-akload').addEventListener('click', () => agKeyLoad($('#qa-akfpass').value));
$('#qa-akfpass').addEventListener('keydown', (e) => { if (e.key === 'Enter') agKeyLoad($('#qa-akfpass').value); });
$('#qa-sign').addEventListener('click', () => {
  if (!agKey && !me) return nav('/keys');
  const b = $('#qa-sign'), st = $('#qa-sst'), k = agSigner(); st.className = 'nv-out'; st.textContent = 'Signing…'; b.disabled = true;
  $('#qa-save').classList.add('hide'); $('#qa-copy').classList.add('hide');
  setTimeout(() => { // let "Signing…" paint first: SLH-DSA takes a moment
    try {
      if (agKey && agKey.expires && agKey.expires <= Date.now()) throw new Error(`This agent key expired ${when(agKey.expires)}. Issue a new one below.`);
      agLast = QA.signReceipt(k, { agent: $('#qa-addr').value.trim(), question: $('#qa-q').value, answer: $('#qa-a').value, sources: $('#qa-src').value, hash: $('#qa-hash').checked, keepText: !$('#qa-bare').checked });
      const txt = JSON.stringify(agLast, null, 2);
      st.classList.add('ok'); st.innerHTML = `<b>Signed ${esc(new Date(agLast.t).toISOString().slice(11, 19))} UTC.</b> ${agKey ? 'Agent key' : 'Key'} ${esc(k.id)} · ${agLast.sig_hash ? 'ML-DSA-65 + SLH-DSA' : 'ML-DSA-65'} · ${agLast.question != null ? 'with text' : 'hashes only'} · ${nf(new TextEncoder().encode(txt).length)} bytes. It checks out only if ${esc(B.short(agLast.agent))} ${agKey ? 'issued this agent key' : 'has this key published'}.`;
      $('#qa-save').classList.remove('hide'); $('#qa-copy').classList.remove('hide');
    } catch (e) { agLast = null; st.classList.add('bad'); st.textContent = e.message; }
    finally { b.disabled = false; }
  }, 40);
});
// Agent Key (0.28): issue, download, list, revoke
let akNew = null;
$('#qa-ak-new').addEventListener('click', async () => {
  if (!me) return nav('/keys');
  const b = $('#qa-ak-new'), st = $('#qa-ak-st'); b.disabled = true; st.className = 'nv-out'; $('#qa-ak-save').classList.add('hide'); akNew = null;
  try {
    const pass = $('#qa-akpass').value;
    if (pass && pass.length < 10) throw new Error('A key file passphrase is at least 10 characters, or leave it empty.');
    st.textContent = 'Making a new agent key and simulating…';
    const p = await QA.prepareAgentKey(me, { days: +$('#qa-days').value });
    const h = await sendStep(p, st, '');
    st.textContent = 'On chain. Preparing the key file…';
    akNew = { name: `agent-key-${p.agentKey.id}${QA.AK_EXT}`, text: await QA.agentKeyFile(p.agentKey, p.owner, p.expires, pass) };
    $('#qa-akpass').value = '';
    st.classList.add('ok'); st.innerHTML = `<b>Agent key ${esc(p.agentKey.id)} issued.</b> Signed over by your key ${esc(me.id)} · expires ${esc(new Date(p.expires * 1000).toISOString().slice(0, 16).replace('T', ' '))} UTC${pass ? ' · file locked with your passphrase' : ' · file not locked'}. Download the key file now: it is shown only once. ${txA(h)}`;
    $('#qa-ak-save').classList.remove('hide');
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#qa-ak-save').addEventListener('click', () => { if (akNew) saveBytes(new TextEncoder().encode(akNew.text), akNew.name, 'application/json'); });
async function akList() {
  const out = $('#qa-ak-out'); out.innerHTML = '<p class="mono note">Reading your agent keys from Robinhood Chain…</p>';
  try {
    const addr = await B.account(), ks = await QA.agentKeysOf(addr);
    if (!ks.length) { out.innerHTML = okLi(null, `${B.short(addr)} has issued no agent keys`, 'Press Issue agent key.'); return; }
    out.innerHTML = `<ul class="list">${ks.slice().reverse().map((k) => `<li><span class="grow"><b class="mono">${esc(k.id)}</b> · <span class="${k.status === 'active' ? 'ok' : 'bad'}">${esc(k.status)}</span><br><span class="mono">issued ${esc(when(k.since.time))} · ${k.status === 'active' ? 'until' : 'ended'} ${esc(when(k.end))}${k.revoked ? ' · revoked for receipts from ' + esc(when(k.revoked.from)) : ''} · signed by ${esc(k.signedBy)}</span></span>${k.status === 'active' && !k.revoked ? `<button class="btn ghost" type="button" data-akrev="${esc(k.id)}">Revoke</button>` : ''}</li>`).join('')}</ul>`;
    out.querySelectorAll('[data-akrev]').forEach((x) => x.addEventListener('click', () => akRevoke(x.dataset.akrev)));
  } catch (e) { out.innerHTML = okLi(false, 'Could not read your agent keys', e.message || 'Cancelled.'); }
}
async function akRevoke(id) {
  if (!me) return nav('/keys');
  const ans = prompt(`Revoke agent key ${id}.\n\nReceipts it signed from what time on should stop counting? Leave as is for now, or type an earlier UTC time (YYYY-MM-DD HH:MM).`, new Date().toISOString().slice(0, 16).replace('T', ' '));
  if (ans == null) return;
  const a = ans.trim(), st = $('#qa-ak-st'); st.className = 'nv-out';
  const t = a === '' ? Date.now() : /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}$/.test(a) ? Date.parse(a.replace(' ', 'T') + ':00Z') : NaN;
  if (!Number.isFinite(t)) { st.classList.add('bad'); st.textContent = 'That time is not in the form YYYY-MM-DD HH:MM (UTC).'; return; }
  try {
    st.textContent = 'Simulating…';
    const p = await QA.prepareAgentKeyRevoke(me, id, { from: Math.floor(Math.min(t, Date.now()) / 1000) });
    const h = await sendStep(p, st, '');
    st.classList.add('ok'); st.innerHTML = `<b>Agent key ${esc(id)} revoked.</b> Its receipts dated from ${esc(new Date(Math.min(t, Date.now())).toISOString().slice(0, 16).replace('T', ' '))} UTC on no longer check out. ${txA(h)}`;
    akList();
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
}
$('#qa-ak-list').addEventListener('click', akList);
$('#qa-save').addEventListener('click', () => { if (agLast) saveBytes(new TextEncoder().encode(JSON.stringify(agLast, null, 2) + '\n'), `receipt-${new Date(agLast.t).toISOString().slice(0, 19).replace(/[:T]/g, '-')}${QA.EXT}`, 'application/json'); });
$('#qa-copy').addEventListener('click', () => { if (agLast) copy(JSON.stringify(agLast, null, 2), 'Receipt copied'); });
function receiptBlock(c) {
  const p = c.profile, st = { current: 'the key this address has in force', earlier: 'an earlier key of this address, in force at that time', before: 'a key published or issued after the time it claims', revoked: 'a key revoked before the time it claims', 'agent key': `an agent key this address issued with ${c.agentKey ? c.agentKey.signedBy : ''}, in force at that time`, 'agent key expired': 'an agent key that had expired by then', 'agent key revoked': 'an agent key revoked for that time', 'owner key revoked': 'an agent key whose owner key was revoked by then' };
  const rows = okLi(c.ok, c.ok ? 'Valid receipt' : 'Not valid', QA.why(c))
    + okLi(p ? (p.retired ? null : true) : null, p ? `Agent “${p.profile.name}”${p.retired ? ' (retired)' : ''}` : 'Agent not registered', c.agent)
    + okLi(c.dsaOk, 'ML-DSA-65 signature', c.keyId ? `key ${c.keyId} · ${st[c.status] || ''}` : 'matches no key this address published')
    + (c.slhOk === null ? '' : okLi(c.slhOk, 'SLH-DSA signature (hash-based)', ''))
    + okLi(c.questionOk, c.questionOk === null ? 'Question not included' : 'Question matches what was signed', c.questionOk === null ? 'only its SHA3-256 hash was signed' : '')
    + okLi(c.answerOk, c.answerOk === null ? 'Answer not included' : 'Answer matches what was signed', c.answerOk === null ? 'only its SHA3-256 hash was signed' : '')
    + okLi(null, 'Time', `${when(c.t)} · the agent’s own clock`);
  const txt = (c.question != null ? `<h4>Question</h4><p class="ag-text">${esc(c.question)}</p>` : '') + (c.answer != null ? `<h4>Answer</h4><p class="ag-text">${esc(c.answer)}</p>` : '');
  const src = c.sources.length ? `<h4>Sources</h4><ul class="list">${c.sources.map((s) => `<li><span class="grow mono">${safeUrl(s) ? `<a class="ul" href="${esc(s)}" target="_blank" rel="noopener nofollow">${esc(s)}</a>` : esc(s)}</span></li>`).join('')}</ul>` : '';
  return `<div class="lk-res">${rows}${txt}${src}</div>`;
}
async function agCheck(text) {
  const out = $('#qa-out'); text = String(text || '').trim();
  if (!text) return toast('Paste a receipt or choose the file first.');
  out.innerHTML = '<p class="mono note">Reading the agent’s key history from Robinhood Chain…</p>';
  try { out.innerHTML = receiptBlock(await QA.checkReceipt(text)); }
  catch (e) { out.innerHTML = okLi(false, 'Could not check this receipt', e.message); }
}
$('#qa-check').addEventListener('click', () => agCheck($('#qa-rc').value));
dropZone($('#qa-drop'), $('#qa-file'));
$('#qa-file').addEventListener('change', async (e) => { const f = e.target.files[0]; if (!f) return; $('#qa-fname').textContent = f.name; if (f.size > 200000) return toast('That file is too large to be a receipt.'); $('#qa-rc').value = await f.text(); agCheck($('#qa-rc').value); });
$('#qa-list').addEventListener('click', async () => {
  const out = $('#qa-all'); out.innerHTML = '<p class="mono note">Reading the registry on Robinhood Chain…</p>';
  try {
    const all = await QA.agents();
    out.innerHTML = all.length ? `<ul class="list">${all.map((a) => `<li><span class="grow"><b>${esc(a.profile.name)}</b>${a.retired ? ' · retired' : ''} · <a class="ul mono" href="/lookup#q=${esc(a.owner)}">${esc(B.short(a.owner))}</a>${a.profile.about ? `<br>${esc(a.profile.about)}` : ''}<br><span class="mono">key ${esc(a.key ? a.key.id : 'none in force')} · updated ${esc(when(a.updated.time))}</span></span>${safeUrl(a.profile.url) ? `<a class="ul" href="${esc(a.profile.url)}" target="_blank" rel="noopener nofollow">link</a>` : ''}</li>`).join('')}</ul>` : okLi(null, 'No agents registered yet', 'Be the first: fill in Register your agent above.');
  } catch (e) { out.innerHTML = okLi(false, 'Could not read the registry', e.message); }
});
// ---------------- quantum vault: sealed files ----------------
function saveBytes(bytes, name, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type: type || 'application/octet-stream' }));
  const a = document.createElement('a'); a.href = url; a.download = name; document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}
const readFile = (f) => f.arrayBuffer().then((b) => new Uint8Array(b));
const tick = () => new Promise((r) => setTimeout(r, 30));
const okLi = (ok, label, detail) => `<p class="vline ${ok === false ? 'bad' : ok ? 'good' : ''}"><b>${ok === false ? '✗' : ok ? '✓' : '·'} ${esc(label)}</b>${detail ? `<br><span class="mono">${esc(detail)}</span>` : ''}</p>`;
dropZone($('#vt-drop'), $('#vt-file')); dropZone($('#vs-drop'), $('#vs-file')); dropZone($('#vo-drop'), $('#vo-file'));
// Try it: a throwaway key, sealed and opened again in this tab.
$('#vt-file').addEventListener('change', async (e) => {
  const f = e.target.files[0]; if (!f) return; const out = $('#vt-out');
  $('#vt-name').textContent = `${f.name} · ${kb(f.size)}`;
  if (f.size > F.MAX) { out.innerHTML = okLi(false, 'Files up to 200 MB for now.'); return; }
  out.innerHTML = okLi(null, 'Making a throwaway key and sealing…'); await tick();
  try {
    const bytes = await readFile(f), k = C.identity(C.newSeed());
    let t0 = performance.now(); const sealed = F.sealFile(k, [k], bytes, { name: f.name, type: f.type, hash: true }); const ts = performance.now() - t0;
    t0 = performance.now(); const o = F.openFile(k, sealed); const to = performance.now() - t0;
    const same = F.fileHash(o.data) === F.fileHash(bytes);
    const tail = sealed.subarray(sealed.length - 3309 - 17088 - 24, sealed.length - 3309 - 17088 - 8);
    out.innerHTML = okLi(true, `Sealed in ${ts.toFixed(0)} ms`, `${kb(bytes.length)} → ${kb(sealed.length)} · ciphertext …${F.hex(tail)}…`)
      + okLi(true, 'Signed twice: ML-DSA-65 and SLH-DSA', 'lattice-based and hash-based · change any byte and it refuses to open')
      + okLi(same, same ? `Opened again in ${to.toFixed(0)} ms. Identical.` : 'Opened, but it does not match', 'SHA-256 ' + F.fileHash(o.data).slice(0, 32) + '…')
      + '<p class="fine">That key is gone now. To keep files, create your own key and seal them to it below.</p>';
  } catch (err) { out.innerHTML = okLi(false, err.message); }
});
let vsFiles = [], vsAddrs = [], vgAddrs = [], vwAddr = null;
// 0.30 Vault Guardians: who they are and how many are needed
function renderGuardians() {
  const box = $('#vg-list'), keep = new Set($$('#vg-list input:checked').map((i) => i.value)), need = +$('#vg-need').value || 2;
  box.innerHTML = data.contacts.map((c) => `<label><input type="checkbox" value="${esc(c.id)}"${keep.has(c.id) ? ' checked' : ''}> ${esc(c.name)} <span class="mono">${esc(c.id.slice(0, 9))}</span></label>`).join('')
    + vgAddrs.map((k) => `<label><input type="checkbox" value="a:${esc(k.addr)}"${keep.has('a:' + k.addr) || !keep.size ? ' checked' : ''}> ${esc(B.short(k.addr))} <span class="mono">key ${esc(k.id.slice(0, 9))}</span></label>`).join('')
    || '<span class="fine">Add each guardian by their 0x address below (they need a published key), or add their key card on the <a class="ul" href="/keys">Keys</a> page.</span>';
  vgNeed(need);
}
function vgNeed(want) {
  const n = $$('#vg-list input:checked').length, sel = $('#vg-need'), cur = want || +sel.value || 2;
  sel.innerHTML = n < 2 ? '<option value="2">Pick at least 2 guardians first</option>' : Array.from({ length: n - 1 }, (_, i) => i + 2).map((k) => `<option value="${k}"${k === Math.min(cur, n) ? ' selected' : ''}>${k} of ${n}</option>`).join('');
}
$('#vg-on').addEventListener('change', (e) => { $('#vg-box').classList.toggle('hide', !e.target.checked); renderGuardians(); });
$('#vg-list').addEventListener('change', () => vgNeed());
// 0.31 Quantum Will: the owner's address comes from the wallet
$('#vw-on').addEventListener('change', async (e) => {
  const box = $('#vw-box'), st = $('#vw-addr'); box.classList.toggle('hide', !e.target.checked); if (!e.target.checked) return;
  st.textContent = 'Connecting your wallet: the will is tied to your address…';
  try { vwAddr = await B.account(); st.textContent = `Your address: ${B.short(vwAddr)}. Check in from this wallet.`; }
  catch (err) { e.target.checked = false; box.classList.add('hide'); st.textContent = ''; toast(err.message || 'Cancelled.'); }
});
async function willOf(e) { return F.willStatus(e, await B.lastCheckin(e.guard.will.a)); }
const willText = (w) => `Quantum Will · owner ${B.short(w.addr)} · ${w.checkedIn ? `last check-in ${when(w.lastTime)}` : `no check-in since it was sealed ${when(w.from)}`} · ${w.quietDays} of ${w.days} days quiet · ${w.due ? 'guardians may release now' : `guardians can release in ${w.leftDays} day${w.leftDays === 1 ? '' : 's'}`}`;
$('#vw-check').addEventListener('click', async () => {
  const b = $('#vw-check'), st = $('#vw-st'); b.disabled = true;
  try {
    st.textContent = 'Connecting your wallet…'; const from = await B.account();
    st.textContent = 'Preparing and simulating the check-in…';
    const p = await B.prepare(B.callCheckin(from), { from });
    const h = await sendStep(p, st, 'Check-in.');
    const l = await B.lastCheckin(from);
    st.textContent = `✓ Checked in from ${B.short(from)}${l ? ` · ${when(l.time)} · block ${nf(l.block)} · ${l.count} check-in${l.count > 1 ? 's' : ''} in all` : ''} · tx ${h.slice(0, 10)}…`;
  } catch (e) { st.textContent = e.message || 'Cancelled.'; }
  b.disabled = false;
});
$('#vw-see').addEventListener('click', async () => {
  const st = $('#vw-st');
  try { st.textContent = 'Reading QuillBook…'; const from = await B.account(), l = await B.lastCheckin(from); st.textContent = l ? `${B.short(from)} · last check-in ${when(l.time)} · block ${nf(l.block)} · ${l.count} in all` : `${B.short(from)} has not checked in yet.`; }
  catch (e) { st.textContent = e.message || 'Cancelled.'; }
});
async function vgFind() {
  const v = $('#vg-addr').value.trim(), st = $('#vg-ast'), btn = $('#vg-find');
  if (!v) return; if (vgAddrs.some((k) => k.addr === v.toLowerCase())) { st.textContent = 'Already added.'; return; }
  btn.disabled = true; st.textContent = 'Reading QuillBook…';
  try { const k = await B.sealKeyOf(v); vgAddrs.push(k); $('#vg-addr').value = ''; renderGuardians(); $(`#vg-list input[value="a:${k.addr}"]`).checked = true; vgNeed(); st.textContent = `✓ guardian ${B.short(k.addr)} · key ${k.id}`; }
  catch (err) { st.textContent = err.message; }
  btn.disabled = false;
}
$('#vg-find').addEventListener('click', vgFind);
$('#vg-addr').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); vgFind(); } });
function renderVault() {
  const to = $('#vs-to'), keep = new Set($$('#vs-to input:checked').map((i) => i.value));
  const ck = (v, def) => (keep.size ? keep.has(v) : def) ? ' checked' : '';
  to.innerHTML = `<label><input type="checkbox" value="me"${ck('me', true)}> Me <span class="mono">${esc(me.id.slice(0, 9))}</span></label>` + data.contacts.map((c) => `<label><input type="checkbox" value="${esc(c.id)}"${ck(c.id, false)}> ${esc(c.name)} <span class="mono">${esc(c.id.slice(0, 9))}</span></label>`).join('')
    + vsAddrs.map((k) => `<label><input type="checkbox" value="a:${esc(k.addr)}" checked> ${esc(B.short(k.addr))} <span class="mono">key ${esc(k.id.slice(0, 9))} · QuillBook</span></label>`).join('')
    + (data.contacts.length || vsAddrs.length ? '' : '<span class="fine">To share a file, add a 0x address below, or a key card on the <a class="ul" href="/keys">Keys</a> page.</span>');
  renderGuardians();
  const l = $('#vs-list'), rows = data.vault || [];
  l.innerHTML = rows.length ? rows.slice().reverse().map((x) => `<li><span class="grow">${esc(x.name)}<br><span class="mono">${x.guard ? 'guardians ' + esc(x.guard) + ' · ' : ''}${x.files ? x.files + ' files · ' : ''}${kb(x.size)} · for ${esc(x.to)} · ${esc(when(x.t))} · sealed SHA-256 ${esc(x.hash.slice(0, 12))}…</span></span></li>`).join('') : '<li class="mono">Nothing sealed yet.</li>';
}
// a folder name, from the first path part of a folder pick
const vsFolder = () => { const r = vsFiles[0]?.webkitRelativePath || ''; return r.includes('/') ? r.split('/')[0] : ''; };
function pickFiles(list) {
  vsFiles = [...(list || [])]; $('#vs-st').textContent = '';
  const total = vsFiles.reduce((n, f) => n + f.size, 0), n = vsFiles.length;
  $('#vs-name').textContent = !n ? 'Choose files or drop them here' : n === 1 ? `${vsFiles[0].name} · ${kb(total)}` : `${vsFolder() ? vsFolder() + ' · ' : ''}${n} files · ${kb(total)} · sealed together into one`;
  $('#vs-go').disabled = !n;
  if (total > F.MAX) { $('#vs-st').textContent = 'Files up to 200 MB in total for now.'; $('#vs-go').disabled = true; }
  if (n > F.MAX_FILES) { $('#vs-st').textContent = `Up to ${F.MAX_FILES} files at a time.`; $('#vs-go').disabled = true; }
}
$('#vs-file').addEventListener('change', (e) => pickFiles(e.target.files));
$('#vs-dir').addEventListener('change', (e) => pickFiles(e.target.files));
async function vsFind() {
  const v = $('#vs-addr').value.trim(), st = $('#vs-ast'), btn = $('#vs-find');
  if (!v) return; if (vsAddrs.some((k) => k.addr === v.toLowerCase())) { st.textContent = 'Already added.'; return; }
  btn.disabled = true; st.textContent = 'Reading QuillBook…';
  try {
    const k = await B.sealKeyOf(v);
    vsAddrs.push(k); $('#vs-addr').value = ''; renderVault();
    st.textContent = `✓ ${B.short(k.addr)} · key ${k.id} · published ${when(k.time)}`;
  } catch (err) { st.textContent = err.message; }
  btn.disabled = false;
}
$('#vs-find').addEventListener('click', vsFind);
$('#vs-addr').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); vsFind(); } });
$('#vs-go').addEventListener('click', async () => {
  if (!me || !vsFiles.length) return; const b = $('#vs-go'), st = $('#vs-st');
  const ids = $$('#vs-to input:checked').map((i) => i.value), gOn = $('#vg-on').checked;
  const gids = gOn ? $$('#vg-list input:checked').map((i) => i.value) : [];
  const gkeys = [...data.contacts.filter((c) => gids.includes(c.id)).map(recipient), ...vgAddrs.filter((k) => gids.includes('a:' + k.addr))];
  if (gOn && gkeys.length < 2) return toast('Pick at least 2 guardians.');
  if (!ids.length && !gOn) return toast('Pick at least one key: yours, a contact’s or an address.');
  const wOn = gOn && $('#vw-on').checked;
  if (wOn && !vwAddr) return toast('Quantum Will: connect your wallet first.');
  const guardians = gOn ? { need: +$('#vg-need').value, keys: gkeys, ...(wOn ? { will: { addr: vwAddr, days: +$('#vw-days').value } } : {}) } : null;
  const people = data.contacts.filter((c) => ids.includes(c.id)), addrs = vsAddrs.filter((k) => ids.includes('a:' + k.addr));
  const rec = [...(ids.includes('me') ? [me] : []), ...people.map(recipient), ...addrs];
  b.disabled = true; st.textContent = 'Sealing on this device…'; await tick();
  try {
    const files = []; for (const f of vsFiles) files.push({ name: f.webkitRelativePath || f.name, type: f.type, bytes: await readFile(f) });
    const sealed = F.sealFiles(me, rec, files, { name: vsFolder() || `${files.length} files`, hash: $('#vs-hash').checked, guardians });
    const base = files.length === 1 ? F.safeName(files[0].name) : F.safeName(vsFolder() || `${files.length} files`).replace(/\.zip$/i, '') + '.zip';
    const name = base + F.EXT, size = files.reduce((n, f) => n + f.bytes.length, 0);
    saveBytes(sealed, name, 'application/octet-stream');
    (data.vault ||= []).push({ name: base, size, files: files.length > 1 ? files.length : undefined, guard: guardians ? `${guardians.need} of ${guardians.keys.length}${guardians.will ? ` · will ${guardians.will.days} days` : ''}` : undefined, to: [...(ids.includes('me') ? ['me'] : []), ...people.map((c) => c.name), ...addrs.map((k) => B.short(k.addr))].join(', ') || 'guardians only', t: Date.now(), hash: F.fileHash(sealed) });
    await save(); renderVault();
    st.textContent = `Saved ${name} (${kb(sealed.length)}${files.length > 1 ? `, ${files.length} files inside` : ''}). Keep it anywhere. ${guardians ? `It opens ${rec.length ? 'with your key, or ' : ''}with ${guardians.need} of ${guardians.keys.length} guardian shares${guardians.will ? `, after ${guardians.will.days} days without a check-in from ${B.short(guardians.will.addr)}` : ''}.` : 'Only the keys you picked can open it.'}`;
  } catch (err) { st.textContent = err.message; }
  b.disabled = false;
});
// ---- open, list and preview
let voOpened = null, voParts = null, voUrl = null;
function voPreview(name, bytes) {
  const box = $('#vo-pv'), k = F.previewKind(name);
  if (voUrl) { URL.revokeObjectURL(voUrl); voUrl = null; }
  box.textContent = ''; box.classList.toggle('hide', !k); if (!k) return;
  const head = document.createElement('p'); head.className = 'mono note'; head.textContent = `Preview · ${name} · only on this device`; box.append(head);
  if (k.kind === 'text') {
    const pre = document.createElement('pre'); const cut = bytes.length > F.PREVIEW_TEXT;
    pre.textContent = new TextDecoder().decode(bytes.subarray(0, F.PREVIEW_TEXT)) + (cut ? '\n\n… the rest is not shown. Save the file to read it all.' : ''); box.append(pre); return;
  }
  voUrl = URL.createObjectURL(new Blob([bytes], { type: k.type }));
  if (k.kind === 'image') { const img = document.createElement('img'); img.alt = name; img.src = voUrl; box.append(img); }
  else { const fr = document.createElement('iframe'); fr.title = name; fr.src = voUrl; box.append(fr); const a = document.createElement('p'); a.className = 'fine'; a.textContent = 'No PDF shown? Some phones can’t show PDFs in a page. Save it to read it.'; box.append(a); }
}
function voList() {
  const ul = $('#vo-files'); ul.classList.toggle('hide', !voParts);
  if (!voParts) { ul.innerHTML = ''; return; }
  ul.innerHTML = voParts.map((p, i) => `<li><span class="grow">${esc(p.name)}<br><span class="mono">${kb(p.bytes.length)}</span></span>${F.previewKind(p.name) ? `<button class="btn ghost sm" type="button" data-pv="${i}">View</button>` : ''}<button class="btn ghost sm" type="button" data-sv="${i}">Save</button></li>`).join('');
}
$('#vo-files').addEventListener('click', (e) => {
  const v = e.target.closest('[data-pv]'), s = e.target.closest('[data-sv]');
  if (v) { const p = voParts[+v.dataset.pv]; voPreview(p.name, p.bytes); $('#vo-pv').scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }
  if (s) { const p = voParts[+s.dataset.sv]; saveBytes(p.bytes, F.safeName(p.name), F.previewKind(p.name)?.type || 'application/octet-stream'); }
});
// try every key you have (current, then older ones); a guardian file says who you are to it
function openWithKeys(bytes, opts) {
  let gErr = null, err = null;
  for (const k of MS.myKeys(me)) {
    try { return F.openFile(k, bytes, opts); }
    catch (e) { if (e.code === 'guardians') { if (!gErr || e.guardian >= 0) gErr = e; continue; } if (/not sealed to your key/.test(e.message)) { err = e; continue; } throw e; }
  }
  throw gErr || err;
}
let voBytes = null, voHead = '', vgShares = [], vgInfo = null;
function voShow(o) {
  voOpened = o; voParts = o.meta.files > 1 ? F.unbundle(o.data) : null;
  $('#vo-out').innerHTML = voHead + okLi(true, voParts ? `Opened: ${voParts.length} files` : `Opened: ${o.meta.name}`, `${kb(o.meta.size)} · sealed ${when(o.meta.t)}${o.guard ? ` · Vault Guardians ${o.guard.k} of ${o.guard.n}` : ''}`);
  $('#vo-save').textContent = voParts ? 'Save all (.zip)' : 'Save the original'; $('#vo-save').classList.remove('hide');
  $('#vg-open').classList.add('hide');
  voList(); if (!voParts) voPreview(o.meta.name, o.data);
}
$('#vo-file').addEventListener('change', async (e) => {
  const f = e.target.files[0]; if (!f) return; const out = $('#vo-out');
  $('#vo-name').textContent = `${f.name} · ${kb(f.size)}`; $('#vo-save').classList.add('hide'); voOpened = null; voParts = null; voList(); voPreview('', new Uint8Array(0));
  $('#vg-open').classList.add('hide'); vgShares = []; vgInfo = null; voBytes = null; $('#vg-sout').innerHTML = ''; $('#vg-rst').textContent = ''; $('#vg-sname').textContent = 'Choose .qqg files';
  out.innerHTML = okLi(null, 'Checking the signature…'); await tick();
  try {
    const bytes = await readFile(f);
    const info = F.inspectFile(bytes);
    const sid = C.signerId(info.fromPk);
    const by = me && sid === C.signerId(me.sigPk) ? 'you' : (contactBySig(info.fromPk)?.name || 'an unknown key · ' + sid);
    if (!info.signed) { out.innerHTML = okLi(false, 'Signature check failed', 'this file was changed after it was sealed'); return; }
    if (info.hashSigned === false) { out.innerHTML = okLi(false, 'SLH-DSA signature check failed', 'this file was changed after it was sealed'); return; }
    const c = contactBySig(info.fromPk), cHash = c ? C.parseCard(c.card).hashPk : null;
    const mineH = me && info.hashPk && C.hashId(info.hashPk) === C.hashId(me.hashPk);
    const hashLine = info.hashPk ? okLi(true, 'Hash signature checks out', `SLH-DSA (FIPS 205) · ${C.hashId(info.hashPk)}${mineH ? ' · your hash key' : cHash ? (C.hashId(cHash) === C.hashId(info.hashPk) ? ' · matches ' + c.name + '’s card' : ' · NOT the hash key on ' + c.name + '’s card') : ''}`) : okLi(null, 'No hash signature', 'sealed before 0.7 or without the SLH-DSA option');
    const what = info.meta.files > 1 ? `${info.meta.files} files · ${kb(info.meta.size)}` : `${info.meta.name} · ${kb(info.meta.size)}`;
    voHead = okLi(true, `Signed by ${by}`, 'ML-DSA-65 signature checks out') + hashLine;
    if (!me) { out.innerHTML = okLi(true, `Signed by ${by}`, what) + hashLine + okLi(null, info.guard ? `Vault Guardians: opens with ${info.guard.k} of ${info.guard.n} shares` : 'Unlock your key to open it', info.guard ? 'unlock your key to release a share or load shares' : ''); return; }
    try { voShow(openWithKeys(bytes)); }
    catch (err) {
      if (err.code !== 'guardians') throw err;
      voBytes = bytes; vgInfo = err.info;
      out.innerHTML = voHead + okLi(null, `Vault Guardians · needs ${vgInfo.guard.k} of ${vgInfo.guard.n} shares`, `${what} · file ${vgInfo.fileId}${err.guardian >= 0 ? ` · you are guardian ${err.guardian + 1}` : ''}`);
      $('#vg-rel').classList.toggle('hide', err.guardian < 0); $('#vg-open').classList.remove('hide');
      $('#vg-will').textContent = '';
      if (vgInfo.guard.will) { const wl = $('#vg-rst'); wl.textContent = 'Reading the owner’s check-ins…'; willOf(vgInfo).then((w) => { $('#vg-will').textContent = willText(w); wl.textContent = ''; }, (x) => { wl.textContent = x.message; }); }
    }
  } catch (err) { out.innerHTML = okLi(false, err.message); }
});
// a guardian releases their share to one person
async function vgRelease(toSelf) {
  if (!voBytes) return; const st = $('#vg-rst'), v = $('#vg-to').value.trim();
  if (!toSelf && !v) { st.textContent = 'Enter the 0x address of the person who should open it.'; return; }
  if (!toSelf && !confirm(`Release your guardian share to ${v}? Only do this if you agree they should open this file.`)) return;
  st.textContent = toSelf ? 'Releasing to you…' : 'Reading their key from QuillBook…';
  try {
    const to = toSelf ? me : await B.sealKeyOf(v);
    let will = null; if (vgInfo.guard.will) { st.textContent = 'Reading the owner’s check-ins on chain…'; will = await willOf(vgInfo); $('#vg-will').textContent = willText(will); }
    let r = null, err = null; for (const k of MS.myKeys(me)) { try { r = F.releaseShare(k, voBytes, to, { will }); break; } catch (e) { err = e; if (!/not a guardian/.test(e.message)) throw e; } }
    if (!r) throw err;
    const name = `${F.safeName(vgInfo.meta.name)}.share-${r.index + 1}${F.GEXT}`;
    saveBytes(new TextEncoder().encode(r.text), name, 'text/plain');
    st.textContent = `Saved ${name}: guardian ${r.index + 1}’s share, sealed to ${toSelf ? 'you' : B.short(to.addr) + ' · key ' + to.id}. ${toSelf ? 'Load it below with the other shares.' : 'Send them this file.'}`;
  } catch (e) { st.textContent = e.message; }
}
$('#vg-release').addEventListener('click', () => vgRelease(false));
$('#vg-self').addEventListener('click', () => vgRelease(true));
dropZone($('#vg-sdrop'), $('#vg-shares'));
$('#vg-shares').addEventListener('change', async (e) => {
  if (!voBytes || !vgInfo) return; const out = $('#vg-sout'), lines = [];
  for (const f of e.target.files) {
    try {
      const txt = await f.text(), r = withKeys((k) => F.readRelease(k, txt, vgInfo));
      if (vgShares.some((s) => s[0] === r.x)) lines.push(okLi(null, `Guardian ${r.x}: already loaded`, f.name));
      else { vgShares.push(r.share); const who = r.signer === C.signerId(me.sigPk) ? 'you' : (data.contacts.find((c) => c.sid === r.signer)?.name || 'key ' + r.signer); lines.push(okLi(true, `Guardian ${r.x}’s share`, `released by ${who} · ${f.name}`)); }
    } catch (err) { lines.push(okLi(false, err.message, f.name)); }
  }
  $('#vg-sname').textContent = `${vgShares.length} of ${vgInfo.guard.k} shares loaded`;
  out.innerHTML += lines.join('');
  if (vgShares.length >= vgInfo.guard.k) {
    try { voShow(openWithKeys(voBytes, { shares: vgShares })); toast(`Opened with ${vgInfo.guard.k} guardian shares.`); }
    catch (err) { out.innerHTML += okLi(false, err.message); }
  }
  e.target.value = '';
});
$('#vo-save').addEventListener('click', () => { if (voOpened) saveBytes(voOpened.data, F.safeName(voOpened.meta.name), voOpened.meta.type); });

// ---------------- quantum signer: detached signatures ----------------
dropZone($('#sg-drop'), $('#sg-file')); dropZone($('#sc-fdrop'), $('#sc-file')); dropZone($('#sc-sdrop'), $('#sc-sig'));
let sgFile = null, scFile = null, scSig = null;
function renderSign() {
  $('#sg-need').classList.toggle('hide', !!me); wtNeed(); rlNeed();
  $('#sg-go').disabled = !me || !sgFile || sgFile.size > G.MAX;
}
$('#sg-file').addEventListener('change', (e) => {
  sgFile = e.target.files[0] || null; $('#sg-st').textContent = '';
  $('#sg-name').textContent = sgFile ? `${sgFile.name} · ${kb(sgFile.size)}` : 'Choose a file or drop it here';
  if (sgFile && sgFile.size > G.MAX) $('#sg-st').textContent = 'Files up to 200 MB for now.';
  renderSign();
});
$('#sg-go').addEventListener('click', async () => {
  if (!me || !sgFile) return; const b = $('#sg-go'), st = $('#sg-st');
  b.disabled = true; st.textContent = 'Signing on this device…'; await tick();
  try {
    const bytes = await readFile(sgFile);
    const t0 = performance.now(); const s = G.signFile(me, bytes, { name: sgFile.name }); const ms = performance.now() - t0;
    const name = F.safeName(sgFile.name) + G.EXT;
    saveBytes(s, name, 'application/octet-stream');
    st.textContent = `Signed in ${ms.toFixed(0)} ms. Saved ${name} (${kb(s.length)}). Send it with the original file.`;
  } catch (err) { st.textContent = err.message; }
  b.disabled = false;
});
async function runCheck() {
  const out = $('#sc-out');
  if (!scSig) { out.innerHTML = scFile ? okLi(null, 'Now add its .qqs signature', '') : ''; return; }
  out.innerHTML = okLi(null, 'Checking both signatures…'); await tick();
  try {
    const r = G.checkSignature(await readFile(scSig), scFile ? await readFile(scFile) : null);
    const contacts = me ? data.contacts : [];
    const c = contacts.find((x) => x.id === r.id);
    const who = me && r.id === me.id ? 'you' : c ? c.name : null;
    const cHash = c ? C.parseCard(c.card).hashPk : null;
    const hashNote = cHash && C.hashId(cHash) !== r.hashId ? ' · NOT the hash key on ' + c.name + '’s card' : '';
    const head = r.ok ? okLi(true, `Valid. Signed by ${who || 'key ' + r.id}`, `${r.meta.name} · signed ${when(r.meta.t)}`)
      : (r.dsaOk && r.slhOk && r.fileOk === null) ? '' : okLi(false, 'Not valid', r.fileOk === false ? 'this is not the file that was signed, or it has changed' : 'the signature file was changed');
    out.innerHTML = head
      + okLi(r.dsaOk, r.dsaOk ? 'ML-DSA-65 signature checks out' : 'ML-DSA-65 signature check failed', 'lattice-based · FIPS 204')
      + okLi(r.slhOk, r.slhOk ? 'SLH-DSA signature checks out' : 'SLH-DSA signature check failed', `hash-based · FIPS 205 · ${r.hashId}${hashNote}`)
      + (r.fileOk === null ? okLi(null, 'Add the original file', `to check it is the same file: ${r.meta.name} · ${kb(r.meta.size)}`)
        : okLi(r.fileOk, r.fileOk ? 'Same file, byte for byte' : 'Different file', `${r.meta.name} · ${kb(r.meta.size)} · SHA3-256 ${r.meta.sha3.slice(0, 16)}…`))
      + okLi(who ? true : null, `Signer fingerprint ${r.id}`, who === 'you' ? 'your key' : who ? `matches ${who} in your contacts` : 'not in your contacts · compare it with the fingerprint they gave you');
  } catch (err) { out.innerHTML = okLi(false, err.message); }
}
$('#sc-file').addEventListener('change', (e) => { scFile = e.target.files[0] || null; $('#sc-fname').textContent = scFile ? `${scFile.name} · ${kb(scFile.size)}` : '1 · The original file'; runCheck(); });
$('#sc-sig').addEventListener('change', (e) => { scSig = e.target.files[0] || null; $('#sc-sname').textContent = scSig ? `${scSig.name} · ${kb(scSig.size)}` : '2 · Its .qqs signature'; runCheck(); });

// ---------- Quantum Safe Check (0.9) + Quantum Value at Risk (0.10) ----------
let qsLast = [];
let mvList = [];
const QS_LABEL = { exposed: 'Exposed', hidden: 'Hidden', 'hidden-partial': 'Hidden', contract: 'Contract', unknown: 'Not read' };
function qsCard(r) {
  if (r.error) return `<div class="qs-res"><div class="qs-top"><span class="qs-badge">Not checked</span><span class="qs-addr mono">${esc(r.input)}</span></div><p class="qs-adv bad">${esc(r.error)}</p></div>`;
  const v = SC.verdict(r);
  const rows = r.chain === 'evm'
    ? r.chains.map((c) => `<li><b>${esc(c.name)}</b><i class="${esc(c.state || '')}">${esc(c.state || 'not read')}</i><span>${esc(c.why)}</span><em class="qs-amt">${c.wei != null ? esc(SC.fmtEth(c.wei)) : '—'}</em></li>`).join('')
    : `<li><b>Bitcoin</b><i class="${esc(r.btc.state || '')}">${esc(r.btc.state || 'not read')}</i><span>${esc(SC.BTC_TYPE[r.btc.type])} · ${esc(r.btc.why)}${r.source ? ' · ' + esc(r.source) : ''}</span><em class="qs-amt">${r.btc.sats != null ? esc(SC.fmtBtc(r.btc.sats)) : '—'}</em></li>`;
  const note = v === 'hidden-partial' ? '<p class="qs-adv fine">Some chains could not be read just now. Check again to cover them.</p>' : '';
  return `<div class="qs-res"><div class="qs-top"><span class="qs-badge ${esc(v.replace('-partial', ''))}">${QS_LABEL[v]}</span><span class="qs-addr mono">${esc(r.addr)}</span></div><ul class="qs-rows">${rows}</ul><p class="qs-adv">${esc(SC.advice(r))}</p>${note}</div>`;
}
// Quantum Value at Risk (0.10): native balances behind exposed vs hidden keys, from the same chain reads.
function qsVar(res) {
  const ok = res.filter((r) => !r.error); if (!ok.length) return '';
  const q = SC.valueAtRisk(ok), T = q.totals;
  mvList = q.moveFirst;
  const cell = (cls, label, p, note) => `<div class="qv-cell ${cls}"><span>${label}</span><b>${esc(SC.fmtPair(p))}</b><small>${note}</small></div>`;
  const cells = [cell('exposed', 'Behind an exposed key', T.exposed, 'public key already on chain'), cell('hidden', 'Behind a hidden key', T.hidden, 'public key still behind a hash')];
  if (T.contract.ETH > 0n) cells.push(cell('contract', 'In smart contracts', T.contract, 'check the wallets that own them'));
  const move = q.moveFirst.length
    ? `<h4>Move first</h4><ol class="qv-move">${q.moveFirst.map((h, i) => `<li><b>${esc(SC.fmtCoin(h.coin, h.amount))}</b> on ${esc(h.chain)}${h.coin === 'ETH' && !h.own ? ' <i>key exposed on another chain</i>' : ''}<button class="qv-mv" type="button" data-mv="${i}">${h.coin === 'BTC' ? 'How to move' : 'Move'}</button><span class="mono">${esc(h.addr)}</span></li>`).join('')}</ol><p class="fine">Largest first, per coin. Move to a fresh address that has never sent anything, and keep it receive-only. Not urgent today: no quantum computer can do this yet.</p>`
    : `<p class="fine">${T.exposed.ETH + T.exposed.BTC > 0n ? '' : 'No balance sits behind an exposed key in what was read.'}</p>`;
  const pend = q.pendingBtc !== 0n ? `<p class="fine">Plus ${esc(SC.fmtBtc(q.pendingBtc))} unconfirmed on exposed Bitcoin addresses, not counted.</p>` : '';
  const unread = q.unread.length ? `<p class="fine">Not read just now: ${esc([...new Set(q.unread.map((h) => h.chain))].join(', '))}. Totals leave these out. Check again to cover them.</p>` : '';
  return `<div class="qv"><div class="qv-head"><span class="eb">Quantum Value at Risk</span><span class="fine">native balances · no prices</span></div><div class="qv-grid">${cells.join('')}</div>${move}${pend}${unread}<p class="fine">One key controls the same 0x address on every EVM chain, so once its public key is out on one chain, the balance on all of them counts as exposed.</p></div>`;
}
async function qsRun() {
  const out = $('#qs-out'), go = $('#qs-go'), cp = $('#qs-copy');
  cp.classList.add('hide'); qsLast = []; mvClose();
  let list;
  try { list = SC.parseList($('#qs-in').value); } catch (e) { out.innerHTML = okLi(false, e.message); return; }
  if (!list.length) { out.innerHTML = okLi(false, 'Paste at least one address.'); return; }
  go.disabled = true; out.innerHTML = okLi(null, `Reading ${list.length === 1 ? 'the chain' : list.length + ' addresses'}…`);
  try {
    const res = await Promise.all(list.map((p) => (p.error ? p : SC.check(p))));
    out.innerHTML = qsVar(res) + res.map(qsCard).join('');
    qsLast = res.filter((r) => !r.error);
    cp.classList.toggle('hide', !qsLast.length);
  } catch (e) { out.innerHTML = okLi(false, e.message || 'Something went wrong.'); }
  go.disabled = false;
}
$('#qs-go').addEventListener('click', qsRun);
$('#qs-in').addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) qsRun(); });
$('#qs-ex').addEventListener('click', () => {
  $('#qs-in').value = ['0x000000000000000000000000000000000000dEaD', 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh', 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0'].join('\n');
  qsRun();
});
$('#qs-copy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(SC.summary(qsLast)); toast('Result copied.'); } catch { toast('Could not copy. Select the text instead.'); }
});

// ---------- Move to a fresh address (0.11) ----------
// prepare -> simulate -> you sign. ETH only; Bitcoin gets a guide and a check of the fresh address.
let mvItem = null, mvFreshOk = null, mvPrep = null;
function mvClose() { mvItem = mvFreshOk = mvPrep = null; $('#mv-card').classList.add('hide'); document.querySelectorAll('.qv-mv.on').forEach((b) => b.classList.remove('on')); }
function mvReset(keepTo) {
  mvFreshOk = null; mvPrep = null;
  if (!keepTo) $('#mv-to').value = '';
  $('#mv-fresh').innerHTML = ''; $('#mv-sum').innerHTML = ''; $('#mv-st').innerHTML = '';
  $('#mv-prep').disabled = true; $('#mv-sign').classList.add('hide'); $('#mv-sign').disabled = false;
}
function mvOpen(i) {
  const h = mvList[i]; if (!h) return;
  mvItem = h; mvReset();
  document.querySelectorAll('.qv-mv').forEach((b) => b.classList.toggle('on', b.dataset.mv === String(i)));
  const btc = h.coin === 'BTC';
  $('#mv-from').innerHTML = `From <b>${esc(SC.fmtCoin(h.coin, h.amount))}</b> on ${esc(h.chain)} · public key exposed<span class="mono">${esc(h.addr)}</span>`;
  $('#mv-btc').innerHTML = MV.BTC_STEPS.map((x) => `<li>${esc(x)}</li>`).join('');
  $('#mv-btc').classList.toggle('hide', !btc); $('#mv-eth').classList.toggle('hide', btc);
  $('#mv-to').placeholder = btc ? 'bc1q…' : '0x…';
  $('#mv-to-l').textContent = btc ? 'Check your new Bitcoin address: it must never have spent anything' : '1 · A fresh address from your own wallet, one that has never sent anything';
  $('#mv-card').classList.remove('hide');
  $('#mv-card').scrollIntoView({ behavior: 'smooth', block: 'start' });
  setTimeout(() => $('#mv-to').focus({ preventScroll: true }), 300);
}
$('#qs-out').addEventListener('click', (e) => { const b = e.target.closest('[data-mv]'); if (b) mvOpen(Number(b.dataset.mv)); });
$('#mv-close').addEventListener('click', mvClose);
$('#mv-to').addEventListener('input', () => mvReset(true));
document.querySelectorAll('input[name=mv-amt]').forEach((r) => r.addEventListener('change', () => { mvPrep = null; $('#mv-sum').innerHTML = ''; $('#mv-sign').classList.add('hide'); }));
$('#mv-val').addEventListener('input', () => { document.querySelector('input[name=mv-amt][value=set]').checked = true; mvPrep = null; $('#mv-sum').innerHTML = ''; $('#mv-sign').classList.add('hide'); });
$('#mv-check').addEventListener('click', async () => {
  if (!mvItem) return;
  const btn = $('#mv-check'), out = $('#mv-fresh'), btc = mvItem.coin === 'BTC';
  const v = $('#mv-to').value.trim();
  if (!v) { out.innerHTML = okLi(false, 'Paste the fresh address first.'); return; }
  btn.disabled = true; out.innerHTML = okLi(null, btc ? 'Reading Bitcoin…' : 'Reading all five chains…');
  try {
    const r = await MV.checkFresh(v, btc ? null : mvItem.addr);
    if (btc && r.chain !== 'btc') throw new Error('Paste a Bitcoin address (bc1q…) for this move.');
    if (!btc && r.chain !== 'evm') throw new Error('Paste an 0x address to move ETH to.');
    out.innerHTML = okLi(r.ok, r.ok ? 'Fresh address' : 'Not a fresh address', [r.why, r.note].filter(Boolean).join(' '));
    mvFreshOk = r.ok ? r.addr : null;
    $('#mv-prep').disabled = !r.ok;
  } catch (e) { out.innerHTML = okLi(false, e.message); }
  btn.disabled = false;
});
$('#mv-prep').addEventListener('click', async () => {
  if (!mvItem || !mvFreshOk) return;
  const btn = $('#mv-prep'), out = $('#mv-sum');
  let amount = 'max';
  try { if (document.querySelector('input[name=mv-amt]:checked').value === 'set') amount = MV.parseEth($('#mv-val').value); }
  catch (e) { out.innerHTML = okLi(false, e.message); return; }
  btn.disabled = true; $('#mv-sign').classList.add('hide'); $('#mv-st').innerHTML = '';
  out.innerHTML = okLi(null, 'Connecting your wallet, then simulating…');
  try {
    const p = await MV.prepareMove({ item: { chain: mvItem.chain, addr: mvItem.addr }, to: mvFreshOk, amount });
    mvPrep = p;
    const row = (k, v, cls = '') => `<li class="${cls}"><span>${k}</span><b>${esc(v)}</b></li>`;
    out.innerHTML = `<ul class="mv-sum">${row('Move', SC.fmtEth(p.value), 'big')}${row('Chain', p.chain.name)}${row('From', p.from)}${row('To', p.to + ' · fresh')}${row('Network fee, at most', SC.fmtEth(p.fee))}${row('Left in the old address', SC.fmtEth(p.left - p.fee) + ' + any unused fee')}${row('Simulation', 'passed on ' + p.chain.name + ' · eth_call + eth_estimateGas', 'ok')}</ul>`
      + `<p class="fine">${amount === 'max' ? 'Everything minus the fee. Whatever part of the fee is not used stays in the old address as a little dust. ' : ''}ETH only: tokens on this address stay where they are.</p>`;
    $('#mv-sign').classList.remove('hide');
  } catch (e) { out.innerHTML = okLi(false, e.message); }
  btn.disabled = false;
});
$('#mv-sign').addEventListener('click', async () => {
  const p = mvPrep; if (!p) return;
  const btn = $('#mv-sign'), st = $('#mv-st');
  btn.disabled = true; st.className = 'nv-out'; st.innerHTML = okLi(null, 'Confirm in your wallet…');
  try {
    const hash = await MV.sendMove(p);
    const link = `<a class="ul" href="${esc(MV.txLink(p.chain.key, hash))}" target="_blank" rel="noopener">${esc(MV.short(hash))}</a>`;
    st.innerHTML = okLi(null, 'Sent. Waiting for the block…') + `<p class="mono">${link}</p>`;
    const r = await MV.waitMove(p, hash);
    if (!r) st.innerHTML = okLi(null, 'Sent. Still waiting for the block.', 'Open the transaction to follow it.') + `<p class="mono">${link}</p>`;
    else if (!r.ok) { st.className = 'nv-out bad'; st.innerHTML = okLi(false, 'The transaction failed on chain. Nothing moved.', 'block ' + r.block) + `<p class="mono">${link}</p>`; }
    else {
      st.className = 'nv-out ok';
      st.innerHTML = okLi(true, `Moved ${SC.fmtEth(p.value)} to ${MV.short(p.to)}`, `${p.chain.name} · block ${r.block.toLocaleString('en-US')}`) + `<p class="mono">${link}</p><p class="fine">Keep ${esc(MV.short(p.to))} receive-only: the first transaction it sends puts its public key on chain. Run the check again to see the new totals.</p>`;
      mvPrep = null; btn.classList.add('hide');
    }
  } catch (e) { st.className = 'nv-out bad'; st.innerHTML = okLi(false, e.code === 4001 ? 'You cancelled in your wallet. Nothing was sent.' : e.message); btn.disabled = false; }
});

function renderNotary() {
  const l = $('#nt-list');
  if (!me) { l.innerHTML = '<li class="mono">Optional: unlock your key to keep a private list of your records here, encrypted.</li>'; return; }
  const r = data.notary || [];
  l.innerHTML = r.length ? r.map((x) => `<li><span class="grow">${esc(x.name)}<br><span class="mono">${x.hash.slice(0, 16)}… · ${esc(when(x.time))}</span></span><button data-ntcopy="${esc(x.tx)}" type="button">Copy check link</button></li>`).join('') : '<li class="mono">Nothing recorded yet.</li>';
}
$('#nt-list').addEventListener('click', (e) => { const t = e.target.dataset.ntcopy; if (t) copy(base() + 'notary#tx=' + t, 'Check link copied. Send it with the file.'); });

// ---------------- footer meter ----------------
let hfBytes = 0;
try {
  new PerformanceObserver((l) => {
    for (const r of l.getEntries()) if (/hf\.co|huggingface\.co/.test(r.name)) hfBytes += r.transferSize || r.encodedBodySize || 0;
    $('#net').textContent = `Page lock on · your data sent: 0 B${hfBytes ? ` · AI files received: ${(hfBytes / 1e6).toFixed(0)} MB` : ''}`;
  }).observe({ type: 'resource', buffered: true });
} catch { /* old browser */ }

// ---------------- start ----------------
$('#f-card').dataset.count = demoA.card.length;
M.weave($('#drift'));
M.lattice($('#lattice'), { dims: [9, 9, 9], signals: 34, fill: 1.05, edgeAlpha: 0.2, dot: 0.9 });
M.lattice($('#threads'), { dims: [34, 9, 7], signals: 170, wide: true, fill: 1.15, spin: 0.0009, tilt: -0.62, edgeAlpha: 0.26, dot: 0.7, lineWidth: 0.8, wave: true, noDrag: true, label: 'your key' });
setPipe = M.pipeline($('#pipe'));
live(); laneFill();
M.marquee($('#mq'), C.hex(C.inspect(C.seal(demoA, [demoB], { text: 'marquee' })).slots[0]));

// ---------------- Quantum Relay (0.32): build an agent on Quill ----------------
const relayBase = RL.RELAY;
const relay = RL.client(relayBase);
let relayUp = null;
async function relayLive() {
  if (relayUp === null) relayUp = relay.health().then(() => true, () => false);
  const up = await relayUp;
  $$('[data-rlive]').forEach((x) => { x.textContent = up ? 'relay live' : 'preview · not live yet'; x.classList.toggle('on', up); });
  return up;
}
$('#rb-tools').innerHTML = RL.TOOLS.map((t) => `<label class="vto"><input type="checkbox" value="${t}"${['quill_lookup', 'quill_key'].includes(t) ? ' checked' : ''}> <span class="mono">${t.replace('quill_', '')}</span></label>`).join('');
function renderRelay(v) {
  $$('[data-rtab]').forEach((a) => a.classList.toggle('on', a.dataset.rtab === v || (v === 'relay-agent' && a.dataset.rtab === 'relay-dir')));
  relayLive();
  if (v === 'relay-dir') relayDir();
  if (v === 'relay-agent') relayPage(location.hash.slice(1));
}
const rState = (s) => `<span class="rst ${s === 'live' ? 'on' : ''}">${esc(s)}</span>`;
function relayCard(a) {
  return `<a class="card rcard" href="/relay/agent#${esc(a.id)}"><div class="rhd"><b>${esc(a.config.name)}</b>${rState(a.status)}</div><p>${esc(a.config.about || a.config.instructions.slice(0, 140))}</p>
    <p class="fine mono">${esc(a.config.model)} · ${a.answers} signed answers · owner ${esc(B.short(a.owner))} · key ${esc(a.agent_key.id)}</p></a>`;
}
async function relayDir() {
  const out = $('#rd-out'); out.innerHTML = '<p class="mono note">Reading the directory…</p>';
  try { const { agents } = await relay.list(); out.innerHTML = agents.length ? agents.map(relayCard).join('') : okLi(null, 'No listed agents yet', 'Be the first: build one.'); }
  catch (e) { out.innerHTML = okLi(null, 'The directory is empty for now', e.message); }
}
async function relayPage(id) {
  const out = $('#rp-out');
  if (!RL.isId(id)) { out.innerHTML = okLi(false, 'No agent named in the link', 'Open an agent from the Directory.'); return; }
  out.innerHTML = '<p class="mono note">Reading the agent…</p>';
  try {
    const a = await relay.agent(id), c = a.config;
    out.innerHTML = `<header class="phead"><div class="eb">Quantum Relay · agent ${rState(a.status)}</div><h2 class="pt">${esc(c.name)}</h2><p class="plede">${esc(c.about)}</p></header>
      <div class="grid2"><div class="card rchat"><h3>Ask ${esc(c.name)}</h3><div id="rp-log" class="rlog"></div>
        <label class="f"><span>Your question (not private: do not send secrets)</span><textarea id="rp-q" rows="2"></textarea></label>
        <div class="row wrapr"><button class="btn" id="rp-send" type="button"${a.status === 'live' ? '' : ' disabled'}>Ask</button><span class="mono note" id="rp-st"></span></div></div>
      <div class="card"><h3>Who stands behind it</h3>
        ${okLi(true, 'Owner ' + B.short(a.owner), a.owner)}
        ${okLi(a.agent_key.on_chain, 'Agent Key ' + a.agent_key.id, (a.agent_key.on_chain ? 'issued on chain' : 'not on chain yet') + ' · expires ' + when(Date.parse(a.agent_key.expires)))}
        ${okLi(true, 'Config signed by key ' + a.config_key, 'SHA3-256 ' + a.config_sha3)}
        <p class="fine mono">model ${esc(c.provider)}/${esc(c.model)} · tools ${esc(c.tools.map((t) => t.replace('quill_', '')).join(', ') || 'none')} · ${c.perDay} answers a day · ${a.answers} answered</p>
        <p><a class="ul" href="/lookup#q=${esc(a.owner)}">Look up the owner</a> · <a class="ul" href="${esc(relayBase)}/v1/agents/${esc(id)}/receipts" target="_blank" rel="noopener">receipts</a></p></div></div>
      <div class="card"><h3>Instructions</h3><pre class="code rins">${esc(c.instructions)}</pre></div>`;
    const hist = [];
    $('#rp-send').addEventListener('click', async () => {
      const q = $('#rp-q').value.trim(); if (!q) return;
      const b = $('#rp-send'), st = $('#rp-st'); b.disabled = true; st.textContent = 'Asking…';
      hist.push({ role: 'user', content: q });
      try {
        const r = await relay.chat(id, hist), ans = r.choices[0].message.content; hist.push({ role: 'assistant', content: ans });
        const rc = r.quill_receipt, name = `receipt-${id}-${rc.t}${QA.EXT}`;
        $('#rp-log').insertAdjacentHTML('beforeend', `<p class="rq">${esc(q)}</p><div class="ra"><p>${esc(ans).replace(/\*\*([^*\n]{1,200})\*\*/g, '<b>$1</b>')}</p><p class="fine mono">signed ${esc(when(rc.t))} · ${esc(rc.key)} · <a class="ul" href="#" data-rc="${esc(name)}">save receipt</a></p></div>`);
        $('#rp-log').lastElementChild.querySelector('[data-rc]').addEventListener('click', (e) => { e.preventDefault(); saveBytes(new TextEncoder().encode(JSON.stringify(rc, null, 2) + '\n'), name, 'application/json'); });
        $('#rp-q').value = ''; st.textContent = '';
      } catch (e) { hist.pop(); st.textContent = e.message; }
      finally { b.disabled = false; }
    });
  } catch (e) { out.innerHTML = okLi(false, 'Could not read this agent', e.message); }
}
let rbMade = null;
$('#rb-go').addEventListener('click', async () => {
  const b = $('#rb-go'), st = $('#rb-st'); st.className = 'nv-out';
  let cfg;
  try { cfg = RL.normConfig({ name: $('#rb-name').value, about: $('#rb-about').value, instructions: $('#rb-ins').value, provider: $('#rb-prov').value, model: $('#rb-model').value,
    tools: $$('#rb-tools input:checked').map((x) => x.value), perDay: +$('#rb-day').value, maxTokens: +$('#rb-tok').value, days: +$('#rb-days').value, listed: $('#rb-listed').checked }); }
  catch (e) { st.classList.add('bad'); st.textContent = e.message; return; }
  if (!$('#rb-key').value.trim()) { st.classList.add('bad'); st.textContent = 'Give the API key of your AI provider.'; return; }
  if (!me) { toast('Unlock your Quantaquill key first.'); return nav('/keys'); }
  if (!(await relayLive())) { st.classList.add('bad'); st.textContent = 'The relay server is not live yet. Your form is ready; building works once it is running.'; return; }
  b.disabled = true;
  try {
    st.textContent = 'Connecting your wallet…';
    const owner = (await B.account()).toLowerCase(), cur = await B.keyOf(owner);
    if (!cur || cur.id !== me.id || cur.revoked) throw new Error(`${B.short(owner)} must be the address that published your key ${me.id}. Publish it on the Keys page first.`);
    const id = RL.newId();
    st.textContent = 'Signing the config with your key, in this browser…';
    const sig = RL.signConfig(me, owner, id, cfg);
    const made = await relay.create({ id, owner, config: cfg, sig, aiKey: $('#rb-key').value.trim() });
    $('#rb-key').value = '';
    rbMade = { id, owner, key: made.agent_key };
    st.classList.add('ok'); st.innerHTML = `<b>Config signed and sent.</b> Agent <span class="mono">${esc(id)}</span>. Now issue its key on chain.`;
    $('#rb-akid').textContent = made.agent_key.id; $('#rb-step2').classList.remove('hide'); $('#rb-step2').scrollIntoView({ block: 'center', behavior: 'smooth' });
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#rb-issue').addEventListener('click', async () => {
  if (!rbMade) return; if (!me) return nav('/keys');
  const b = $('#rb-issue'), st = $('#rb-st2'); b.disabled = true; st.className = 'nv-out';
  try {
    st.textContent = 'Checking the relay\'s proof and simulating…';
    const p = await RL.prepareHostedKey(me, rbMade.owner, rbMade.key);
    const h = await sendStep(p, st, '');
    st.textContent = 'On chain. Turning the agent on…';
    let a = null;
    for (let i = 0; i < 6 && !a; i++) { try { a = await relay.activate(rbMade.id, h); } catch (e) { if (i === 5) throw e; await new Promise((r) => setTimeout(r, 2500)); } }
    st.classList.add('ok'); st.innerHTML = `<b>Agent key ${esc(rbMade.key.id)} is on chain.</b> ${txA(h)}`;
    const chat = `${location.origin}/relay/agent#${rbMade.id}`, api = `${relayBase}/a/${rbMade.id}/v1/chat/completions`;
    $('#rb-links').innerHTML = `${okLi(true, 'Chat page', chat)}${okLi(true, 'API (OpenAI format)', api)}<div class="row wrapr"><a class="btn" href="/relay/agent#${esc(rbMade.id)}">Open the chat page</a><a class="btn ghost" href="/relay/api">How to use the API</a></div>`;
    $('#rb-done').classList.remove('hide');
  } catch (e) { st.classList.add('bad'); st.textContent = e.message || 'Cancelled.'; }
  finally { b.disabled = false; }
});
$('#ra-load').addEventListener('click', relayMine);
async function relayMine() {
  const out = $('#ra-out'); out.innerHTML = '<p class="mono note">Connecting your wallet…</p>';
  try {
    const owner = await B.account(), { agents } = await relay.mine(owner);
    if (!agents.length) { out.innerHTML = okLi(null, `${B.short(owner)} has built no agents`, 'Build one on the Build tab.'); return; }
    out.innerHTML = `<div class="rgrid">${agents.map((a) => `<div class="card rcard"><div class="rhd"><b>${esc(a.config.name)}</b>${rState(a.status)}</div><p class="fine mono">${esc(a.id)} · key ${esc(a.agent_key.id)} · until ${esc(when(Date.parse(a.agent_key.expires)))} · ${a.answers} answers</p>
      <div class="row wrapr"><a class="btn ghost" href="/relay/agent#${esc(a.id)}">Open</a>${a.status === 'live' ? `<button class="btn ghost" data-ract="pause" data-id="${esc(a.id)}">Pause</button>` : a.status === 'paused' ? `<button class="btn ghost" data-ract="resume" data-id="${esc(a.id)}">Resume</button>` : ''}<button class="btn ghost" data-ract="delete" data-id="${esc(a.id)}">Delete</button></div></div>`).join('')}</div>`;
    out.querySelectorAll('[data-ract]').forEach((x) => x.addEventListener('click', async () => {
      if (!me) return nav('/keys');
      if (x.dataset.ract === 'delete' && !confirm('Delete this agent from the relay? Its receipts still check out. To end its key on chain too, revoke it on the Agent page.')) return;
      try { await relay.act(x.dataset.id, RL.signAction(me, owner.toLowerCase(), x.dataset.id, x.dataset.ract)); toast('Done.'); relayMine(); } catch (e) { toast(e.message); }
    }));
  } catch (e) { out.innerHTML = okLi(false, 'Could not read your agents', e.message || 'Cancelled.'); }
}

M.reveal(); M.counters(); replayTitles = M.blurTitles();
// 0.25.1: titles clear from a blur (blurTitles above); the random-letter effect is gone
initTools({ ai, getMe: () => me, toast });
M.onVisible($('#attack .duel'), () => { if (!attacking) $('#attack-run').click(); });
// The lattice-side ciphertext keeps shifting while idle, so the right lane never looks static.
setInterval(() => { if (!attacking && document.querySelector('[data-view=home]:not(.hide)') && !document.hidden) laneNewReal(); }, 1800);
(async () => {
  const card = await S.get('card');
  if (card) $('#who').textContent = 'Locked · ' + C.parseCard(card).id.slice(0, 4);
  else $('#who').textContent = 'No key yet';
  route();
})();
if ('serviceWorker' in navigator && isSecureContext) navigator.serviceWorker.register('sw.js').catch(() => {});

document.addEventListener('click', (e) => { const b = e.target.closest('[data-copy]'); if (!b) return; navigator.clipboard.writeText(b.dataset.copy).then(() => toast('Contract address copied.'), () => toast(b.dataset.copy)); });
