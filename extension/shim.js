// Runs before app.js inside the extension. The app uses clean paths (/vault); extension files are /vault.html.
(() => {
  const PAGES = new Set(['ai','notebook','rooms','capsule','keys','how','security','faq','bench','holders','notary','quantum','vault','sign','check','lookup','agent','messages','cli','status','roadmap']);
  const fix = (u) => {
    if (typeof u !== 'string' || !u.startsWith('/') || u.startsWith('//')) return u;
    const m = u.match(/^\/([\w]*)([?#].*)?$/); if (!m) return u;
    if (!m[1]) return '/index.html' + (m[2] || '');
    return PAGES.has(m[1]) ? '/' + m[1] + '.html' + (m[2] || '') : u;
  };
  for (const k of ['pushState', 'replaceState']) { const f = history[k].bind(history); history[k] = (s, t, u) => f(s, t, u == null ? u : fix(String(u))); }
  const links = (root) => root.querySelectorAll?.('a[href^="/"]').forEach((a) => { const h = a.getAttribute('href'), n = fix(h); if (n !== h) a.setAttribute('href', n); });
  new MutationObserver((ms) => ms.forEach((m) => m.addedNodes.forEach((n) => { if (n.nodeType === 1) { if (n.matches?.('a[href^="/"]')) links(n.parentNode); links(n); } }))).observe(document.documentElement, { childList: true, subtree: true });
  document.addEventListener('DOMContentLoaded', () => {
    links(document);
    document.documentElement.classList.add('in-ext');
    if (location.hash === '#notsealed') { history.replaceState(null, '', '/index.html'); setTimeout(() => alert('That text is not a Quantaquill sealed envelope.'), 300); }
    // text sent from the right-click menu goes into a new Journal note, once the key is unlocked
    try { chrome.storage?.session?.get('journal').then((o) => {
      if (!o?.journal) return; chrome.storage.session.remove('journal');
      let n = 0; const t = setInterval(() => {
        const nw = document.querySelector('#n-new'), b = document.querySelector('#n-body');
        if (nw && b && nw.offsetParent) { clearInterval(t); nw.click(); setTimeout(() => { b.value = o.journal; b.dispatchEvent(new Event('input', { bubbles: true })); b.focus(); }, 150); }
        else if (++n > 1200) clearInterval(t);
      }, 500);
    }); } catch {}
  });
})();
