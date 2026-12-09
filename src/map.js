// Quill Map (0.25.1): every tool as a living tree of light. Quantaquill is the root, each group a branch, each
// tool a leaf you can click. It sits on the home page; on other pages "Go to" (Ctrl K) drops the same tree down
// in place. Drawn with a small Canvas 2D renderer (no library): branches bend in a slow wind, nodes breathe,
// light flows from the root and pulses run out to the leaves. The labels are ordinary links laid over the
// nodes, so the tree works with a keyboard and a screen reader.
const AMB = [255, 191, 107], CRM = [222, 212, 198], COR = [239, 106, 79], DIM = [150, 132, 110];
export function initMap({ onOpen, onClose } = {}) {
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const map = $('#map'), tree = $('#map-tree'), cv = $('#map-cv'), q = $('#map-q'), scroller = $('#map-scroll'), slot = $('#home-map');
  if (!map) return {};
  const home = map.parentNode, homeNext = map.nextSibling;
  const ctx = cv.getContext('2d'), still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const groups = $$('.m-g', map).map((el) => ({ el, btn: $('.m-gh', el), leaves: $$('li a', el).map((a) => ({ a, id: a.dataset.leaf })) }));
  const rootA = $('.m-root a', map);
  let open = false, inline = false, seen = true, raf = 0, W = 0, H = 0, dpr = 1, mob = false, t0 = 0, last = 0, hot = null, here = null, match = null;
  let N = {}, E = [], P = [], dust = [], pulses = [], nextPulse = 0;
  const sprite = (c) => { const s = document.createElement('canvas'); s.width = s.height = 32; const g = s.getContext('2d'), r = g.createRadialGradient(16, 16, 0, 16, 16, 16);
    r.addColorStop(0, `rgba(${c},1)`); r.addColorStop(.25, `rgba(${c},.55)`); r.addColorStop(1, `rgba(${c},0)`); g.fillStyle = r; g.fillRect(0, 0, 32, 32); return s; };
  const SP = { amb: sprite(AMB), crm: sprite(CRM), cor: sprite(COR), dim: sprite(DIM) };
  let seed = 11; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const groupOf = (id) => groups.find((g) => g.leaves.some((l) => l.id === id));
  const gid = (g) => g.el.dataset.g;
  // ---- layout: resting positions; the wind moves nodes around these every frame
  function layout() {
    mob = innerWidth < 760; W = tree.clientWidth;
    N = {}; E = [];
    const put = (id, x, y, kind, label, lvl, lx = null, ox = x) => (N[id] = { bx: x, by: y, x, y, ox, lx, kind, label, lvl, ph: rnd() * 6.283, flash: 0, h: label ? label.offsetHeight : 0 });
    seed = 11;
    if (!mob) {
      // 0.28.1: a chart that reads left to right: Quantaquill, then the four branches, then every tool
      const rw = rootA.offsetWidth || 200, gw = groups[0]?.btn.offsetWidth || 224, lw = groups[0]?.leaves[0]?.a.offsetWidth || 340;
      const m = W > 1200 ? 90 : 36, gap = Math.min(260, Math.max(60, (W - m * 2 - rw - gw - lw) / 2)), x0 = Math.max(28, (W - rw - gw - lw - gap * 2) / 2);
      const xg = x0 + rw + gap, xl = xg + gw + gap, step = 52, band = 30;
      let y = 46; const tops = groups.map((g) => { const t = y; y += g.leaves.length * step + band; return t; }); H = y - band + 46;
      put('root', x0 + rw, H / 2, 'root', rootA, 0, x0);
      groups.forEach((g, i) => {
        const id = gid(g), n = g.leaves.length, top = tops[i];
        g.el.classList.add('open'); g.btn.setAttribute('aria-expanded', 'true');
        put(id, xg, top + n * step / 2 - step / 2 + 0, 'group', g.btn, 1, xg, xg + gw); E.push(['root', id]);
        g.leaves.forEach((l, k) => { put(l.id, xl, top + k * step, 'leaf', l.a, 2, xl); E.push([id, l.id]); });
      });
      for (const n of Object.values(N)) { n.by += step / 2 - 4; n.y = n.by; }
      N.root.by = N.root.y = H / 2;
    } else {
      const x0 = 30; let y = 40;
      put('root', x0, y, 'root', rootA, 0); let prev = 'root'; y += 76;
      groups.forEach((g) => {
        const id = gid(g), on = g.el.classList.contains('open');
        put(id, x0, y, 'group', g.btn, 1); E.push([prev, id]); prev = id;
        if (on) g.leaves.forEach((l, k) => { put(l.id, x0 + 34, y + 74 + k * 80, 'leaf', l.a, 2); E.push([id, l.id]); });
        y += on ? 74 + g.leaves.length * 80 + 16 : 76;
      });
      H = y + 20;
    }
    tree.style.height = H + 'px';
    dpr = Math.min(devicePixelRatio || 1, 2); cv.width = W * dpr; cv.height = H * dpr; cv.style.width = W + 'px'; cv.style.height = H + 'px';
    P = [];
    E = E.map(([a, b]) => { const e = { a, b, sc: [], root: a === 'root' && !mob }; const n = (a === 'root' ? 10 : 5) * (mob ? .6 : 1);
      for (let i = 0; i < n; i++) P.push({ e, t: rnd(), v: .05 + rnd() * .08, j: [(rnd() - .5) * 2.4, (rnd() - .5) * 2.4], r: .5 + rnd() * .7 });
      return e; });
    for (const [id, n] of Object.entries(N)) { const c = n.kind === 'root' ? 90 : 0, R = n.kind === 'root' ? 15 : n.kind === 'group' ? 9 : 5;
      for (let i = 0; i < c * (mob ? .6 : 1); i++) { const a = rnd() * 6.283, rr = R * Math.sqrt(rnd()); P.push({ node: id, o: [Math.cos(a) * rr, Math.sin(a) * rr], w: rnd() * 6.283, sp: (rnd() - .5) * 1.2, r: .6 + rnd() * .8 }); } }
    // fireflies drifting up through the branches
    dust = []; for (let i = 0; i < 0; i++) dust.push({ x: rnd() * W, y: rnd() * H, v: 4 + rnd() * 10, ph: rnd() * 6.283, r: .4 + rnd() * .7 });
    pulses = [];
  }
  // ---- the wind: a slow gust that rolls across the tree, plus a little life of its own on every node
  function wind(t) {
    for (const n of Object.values(N)) {
      const amp = 0, gust = Math.sin(t * .55 - n.bx * .004) * .7 + Math.sin(t * 1.7 + n.ph) * .3;
      n.x = n.bx + gust * amp; n.y = n.by + Math.cos(t * .9 + n.ph) * amp * .35;
    }
  }
  // a branch is a cubic curve between two live nodes; it bends a little more in the wind than its ends do
  // 0.28.1: a branch is a bundle of fine strands along one smooth curve: they fan out where they meet a node and
  // draw together in between, and light runs along single strands
  function curve(e) {
    const A = N[e.a], B = N[e.b], pts = [];
    let c1, c2;
    if (!mob) { const ax = A.ox, mx = ax + (B.x - ax) * .5, pts = [];
      for (let i = 0; i <= 40; i++) { const q = i / 40, u = 1 - q, X = u * u * u * ax + 3 * u * u * q * mx + 3 * u * q * q * mx + q * q * q * B.x, Y = u * u * u * A.y + 3 * u * u * q * A.y + 3 * u * q * q * B.y + q * q * q * B.y; pts.push([X, Y]); }
      e.sc = pts; return; }
    if (e.root) { const my = A.y + (B.y - A.y) * .55; c1 = [A.x, my]; c2 = [B.x, A.y + (B.y - A.y) * .45]; }
    else if (mob && B.kind === 'group') { c1 = [A.x, A.y + (B.y - A.y) * .4]; c2 = [B.x, A.y + (B.y - A.y) * .6]; }
    else { c1 = [A.x, A.y + (B.y - A.y) * .78]; c2 = [A.x + (B.x - A.x) * .2, B.y]; }
    for (let i = 0; i <= 40; i++) { const s = i / 40, u = 1 - s; pts.push([u * u * u * A.x + 3 * u * u * s * c1[0] + 3 * u * s * s * c2[0] + s * s * s * B.x, u * u * u * A.y + 3 * u * u * s * c1[1] + 3 * u * s * s * c2[1] + s * s * s * B.y]); }
    e.sc = pts;
  }
  // a point on strand o (-1..1) of a branch: in the middle the strands twist round each other like a cable; at
  // both ends they open out evenly, so the bundle meets a card across its whole side
  const strand = (e, s, o, t) => { const i = Math.max(0, Math.min(39, Math.floor(s * 40))), k = s * 40 - i, A = e.sc[i], B = e.sc[i + 1];
    const x = A[0] + (B[0] - A[0]) * k, y = A[1] + (B[1] - A[1]) * k, dx = B[0] - A[0], dy = B[1] - A[1], l = Math.hypot(dx, dy) || 1;
    const endA = Math.pow(Math.max(0, 1 - s / .2), 1.4), endB = Math.pow(Math.max(0, (s - .78) / .22), 1.4), end = Math.max(endA, endB);
    const twist = Math.sin(o * 3.1 + s * (e.root ? 14 : 11) + (still ? 0 : t * .6)) * (e.root ? 4.2 : 3.8);
    const hA = Math.max(6, N[e.a].h / 2 - 7), hB = Math.max(6, N[e.b].h / 2 - 7);
    const open = mob ? o * (endB ? (e.root ? 14 : 19) : (e.root ? 12 : 5)) : o * (endB ? hB : (e.root ? Math.min(hA, 14) : hA));
    const w = twist * (1 - end) + open * end;
    return [x - dy / l * w, y + dx / l * w]; };
  const at = (e, s) => { const i = Math.max(0, Math.min(39, Math.floor(s * 40))), k = s * 40 - i, A = e.sc[i], B = e.sc[i + 1]; return [A[0] + (B[0] - A[0]) * k, A[1] + (B[1] - A[1]) * k]; };
  const isTrunk = (e, g) => { const ids = groups.map(gid), gi = ids.indexOf(g), bi = ids.indexOf(e.b); return bi >= 0 && bi <= gi; };
  const hotEdge = (e) => { const h = hot || here; if (!h) return false; const gg = groupOf(h), g = gg && gid(gg); return (e.b === h && e.a === g) || (e.a === 'root' && e.b === g) || (mob && g && isTrunk(e, g)); };
  const nodeHot = (id) => { const h = hot || here; if (!h) return id === 'root'; const gg = groupOf(h), g = gg && gid(gg); return id === 'root' || id === h || id === g; };
  const faded = (id) => match && N[id]?.kind === 'leaf' && !match.has(id);
  // a pulse is a comet of light that runs root -> branch -> leaf, and makes the leaf flash when it lands
  function spawnPulse(to) {
    const leaves = E.filter((e) => N[e.b].kind === 'leaf'); if (!leaves.length) return;
    const le = to ? leaves.find((e) => e.b === to) : leaves[Math.floor(Math.random() * leaves.length)]; if (!le) return;
    const path = [le]; let cur = le.a; while (cur !== 'root') { const up = E.find((e) => e.b === cur); if (!up) break; path.unshift(up); cur = up.a; }
    pulses.push({ path, s: 0, v: to ? 2.6 : 1.1 + Math.random() * .6 });
  }
  function frame(now) {
    if (!open || !seen) { raf = 0; return; }
    const t = Math.max(0, (now - t0) / 1000), dt = Math.min(.05, Math.max(0, (now - (last || now)) / 1000)), grow = still ? 1 : Math.min(1, t / 1.1); last = now;
    wind(t); for (const e of E) curve(e, t);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    ctx.globalCompositeOperation = 'lighter';
    for (const d of dust) { if (!still) { d.y -= d.v * dt; d.x += Math.sin(t * .7 + d.ph) * 6 * dt; if (d.y < -10) { d.y = H + 10; d.x = Math.random() * W; } }
      const tw = .5 + .5 * Math.sin(t * 2.1 + d.ph), r = 3.2 * d.r; ctx.globalAlpha = .45 * d.r * tw; ctx.drawImage(SP.dim, d.x - r, d.y - r, r * 2, r * 2); }
    // branches: a bundle of hair-thin strands, brighter on the path you point at
    for (const e of E) { const h = hotEdge(e), f = faded(e.b), lim = Math.ceil(40 * grow), ns = e.root ? 12 : 9;
      ctx.globalCompositeOperation = 'source-over'; ctx.strokeStyle = h ? `rgb(${AMB})` : '#f3eee5'; ctx.lineWidth = h ? .9 : .7;
      for (let j = 0; j < ns; j++) { const o = ns === 1 ? 0 : -1 + 2 * j / (ns - 1); ctx.beginPath();
        for (let i = 0; i <= lim; i++) { const [x, y] = strand(e, i / 40, o, t); i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); }
        ctx.globalAlpha = f ? .05 : h ? .8 : .42; ctx.stroke(); } }
    ctx.globalCompositeOperation = 'lighter';
    for (const p of P) {
      let x, y, spr, a, r;
      if (p.e) { const h = hotEdge(p.e), f = faded(p.e.b); if (!still) p.t = (p.t + p.v * (h ? 1.7 : 1) * dt) % 1; [x, y] = strand(p.e, p.t * grow, Math.round(p.j[0] / 1.2 * 4) / 4, t);
        if (grow < 1) continue; ctx.globalCompositeOperation = 'source-over'; ctx.globalAlpha = f ? .1 : h ? .95 : .7; ctx.fillStyle = h ? `rgb(${AMB})` : '#f3eee5'; ctx.beginPath(); ctx.arc(x, y, 1.3, 0, 6.283); ctx.fill(); ctx.globalCompositeOperation = 'lighter'; continue; }
      else { const n = N[p.node]; if (!n) continue; const h = nodeHot(p.node), f = faded(p.node), w = still ? p.w : p.w + t * p.sp, br = 1 + .14 * Math.sin(t * 1.6 + n.ph) + n.flash * .6;
        x = n.x + (p.o[0] * Math.cos(w) - p.o[1] * Math.sin(w)) * br; y = n.y + (p.o[0] * Math.sin(w) + p.o[1] * Math.cos(w)) * br;
        spr = p.node === here && !hot ? SP.cor : h || n.flash > .2 ? SP.amb : SP.crm; a = (f ? .06 : h ? (n.kind === 'root' ? .55 : .85) : .45 + n.flash * .5) * Math.min(1, grow * 1.4); r = (n.kind === 'root' ? 5.5 : n.kind === 'group' ? 5 : 3.8) * p.r * (h ? 1.25 : 1); }
      ctx.globalAlpha = a; ctx.drawImage(spr, x - r, y - r, r * 2, r * 2);
    }
    // pulses
    if (false) { spawnPulse(); nextPulse = t + .5 + Math.random() * .9; }
    pulses = pulses.filter((u) => {
      u.s += u.v * dt; const seg = Math.floor(u.s); if (seg >= u.path.length) { const leaf = N[u.path[u.path.length - 1].b]; if (leaf) leaf.flash = 1; return false; }
      for (let k = 0; k < 10; k++) { const ss = u.s - k * .025, sg = Math.floor(ss); if (sg < 0) break; const [x, y] = at(u.path[sg], ss - sg), r = (9 - k * .7); ctx.globalAlpha = .9 * (1 - k / 10); ctx.drawImage(SP.amb, x - r, y - r, r * 2, r * 2); }
      return true; });
    for (const n of Object.values(N)) n.flash = Math.max(0, n.flash - dt * 1.4);
    ctx.globalAlpha = 1; ctx.globalCompositeOperation = 'source-over';
    // a solid dot at every node, breathing
    for (const [id, n] of Object.entries(N)) { if (n.kind !== 'root') continue; const h = nodeHot(id), r = (n.kind === 'root' ? 9 : n.kind === 'group' ? 4.5 : 3) * (1 + .1 * Math.sin(t * 1.6 + n.ph) + n.flash * .5) * (id === hot ? 1.5 : 1);
      ctx.globalAlpha = (faded(id) ? .2 : 1) * Math.min(1, grow * 1.4); ctx.fillStyle = id === here && !hot ? `rgb(${COR})` : h || n.flash > .3 ? `rgb(${AMB})` : `rgb(${CRM})`; ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 6.283); ctx.fill(); }
    ctx.globalAlpha = 1;
    // labels ride along with their nodes
    for (const n of Object.values(N)) { const el = n.label; if (!el) continue;
      if (!mob) { el.style.transform = `translate(${n.lx.toFixed(1)}px,${(n.y - n.h / 2).toFixed(1)}px)`; el.style.opacity = Math.min(1, grow * 1.3); continue; }
      const dx = n.kind === 'root' ? (mob ? 22 : 0) : n.kind === 'leaf' ? 1 : 14, dy = n.kind === 'root' ? (mob ? -n.h / 2 : -n.h - 22) : -n.h / 2;
      el.style.transform = `translate(${(n.x + dx).toFixed(1)}px,${(n.y + dy).toFixed(1)}px)${n.kind === 'root' && !mob ? ' translateX(-50%)' : ''}`; el.style.opacity = Math.min(1, grow * 1.3); }
    raf = requestAnimationFrame(frame);
  }
  const kick = () => { if (open && seen && !raf) { last = 0; raf = requestAnimationFrame(frame); } };
  // only draw while the tree is on screen
  const io = 'IntersectionObserver' in window ? new IntersectionObserver(([e]) => { seen = e.isIntersecting; kick(); }) : null;
  io?.observe(tree);
  function start() { layout(); t0 = performance.now(); nextPulse = 1.2; kick(); }
  // home page: the tree lives in the page
  function mountInline() {
    if (inline || !slot) return; if (open) hide(); inline = true; open = true;
    slot.appendChild(map); map.classList.add('inline'); map.classList.remove('hide'); map.removeAttribute('aria-modal'); map.setAttribute('role', 'navigation'); map.style.top = '';
    if (innerWidth < 760) groups.forEach((g) => { g.el.classList.remove('open'); g.btn.setAttribute('aria-expanded', 'false'); });
    start();
  }
  function unmountInline() {
    if (!inline) return; inline = false; open = false; cancelAnimationFrame(raf); raf = 0;
    home.insertBefore(map, homeNext); map.classList.remove('inline'); map.classList.add('hide'); map.setAttribute('role', 'dialog'); map.setAttribute('aria-modal', 'true'); q.value = ''; filter();
  }
  const setHere = (v) => { here = groups.some((g) => g.leaves.some((l) => l.id === v)) ? v : null; v === 'home' ? mountInline() : unmountInline(); };
  // other pages: Go to (Ctrl K) drops the same tree down in place
  function show() {
    if (inline) { map.scrollIntoView({ block: 'start', behavior: 'smooth' }); q.focus({ preventScroll: true }); return; }
    if (open) return; open = true; const hb = document.querySelector('header.nav')?.getBoundingClientRect().bottom || 0; map.style.top = Math.max(0, hb) + 'px'; map.classList.remove('hide'); document.body.classList.add('map-open');
    $('#goto')?.setAttribute('aria-expanded', 'true');
    if (innerWidth < 760) groups.forEach((g) => { const on = here && g.leaves.some((l) => l.id === here); g.el.classList.toggle('open', on); g.btn.setAttribute('aria-expanded', String(on)); });
    start(); scroller.scrollTop = 0;
    setTimeout(() => q.focus({ preventScroll: true }), 30); onOpen?.();
  }
  function hide() { if (!open || inline) return; open = false; cancelAnimationFrame(raf); raf = 0; map.classList.add('hide'); document.body.classList.remove('map-open'); $('#goto')?.setAttribute('aria-expanded', 'false'); q.value = ''; filter(); onClose?.(); }
  function filter() {
    const v = q.value.trim().toLowerCase(); match = v ? new Set() : null;
    for (const g of groups) for (const l of g.leaves) { const ok = !v || l.a.textContent.toLowerCase().includes(v); if (v && ok) match.add(l.id); l.a.classList.toggle('fade', !ok); }
    if (mob && v && open) { groups.forEach((g) => { const on = g.leaves.some((l) => match.has(l.id)); g.el.classList.toggle('open', on); g.btn.setAttribute('aria-expanded', String(on)); }); layout(); }
    hot = match && match.size ? [...match][0] : null;
  }
  $('#goto')?.addEventListener('click', () => (open && !inline ? hide() : show()));
  $('#map-x')?.addEventListener('click', hide);
  map.addEventListener('click', (e) => { if (inline) return; if (e.target.closest('a[href]') || e.target === map || e.target === scroller) hide(); });
  q.addEventListener('input', filter);
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter') { const id = match && [...match][0]; const a = id && groups.flatMap((g) => g.leaves).find((l) => l.id === id)?.a; if (a) { e.preventDefault(); a.click(); } } });
  for (const g of groups) {
    g.btn.addEventListener('click', () => { if (!mob) return; const on = !g.el.classList.contains('open'); g.el.classList.toggle('open', on); g.btn.setAttribute('aria-expanded', String(on)); layout(); });
    g.btn.addEventListener('mouseenter', () => { if (!match) hot = g.leaves[0].id; }); g.btn.addEventListener('mouseleave', () => { if (!match) hot = null; });
    for (const l of g.leaves) { const on = () => { if (!match && hot !== l.id) { hot = l.id; spawnPulse(l.id); } }, off = () => { if (!match) hot = null; };
      l.a.addEventListener('mouseenter', on); l.a.addEventListener('focus', on); l.a.addEventListener('mouseleave', off); l.a.addEventListener('blur', off); }
  }
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && open && !inline) { e.preventDefault(); hide(); return; }
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName) || document.activeElement?.isContentEditable;
    if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') || (e.key === '/' && !typing && !(open && !inline))) { e.preventDefault(); open && !inline ? q.focus() : show(); }
  });
  let rz = 0; addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => { if (open) layout(); }, 120); });
  return { show, hide, setHere };
}
