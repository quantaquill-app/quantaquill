// Quantaquill extension: right-click menus. Nothing is sent anywhere; the app opens in a tab of the extension.
const open = (page, hash = '') => chrome.tabs.create({ url: chrome.runtime.getURL(page + '.html') + hash });
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: 'open-sealed', title: 'Open with Quantaquill', contexts: ['selection', 'link'] });
    chrome.contextMenus.create({ id: 'journal', title: 'Save to Quantaquill Journal (encrypted)', contexts: ['selection'] });
    chrome.contextMenus.create({ id: 'lookup', title: 'Look up on Quantaquill', contexts: ['selection'] });
    chrome.contextMenus.create({ id: 'vault', title: 'Open Quantum Vault', contexts: ['page', 'action'] });
  });
});
// A sealed envelope is "#e=…" in a Quantaquill link, or the envelope text itself.
function envelope(s) {
  s = String(s || '').trim();
  const m = s.match(/#e=([A-Za-z0-9_\-.~:%]+)/); if (m) return decodeURIComponent(m[1]);
  const t = s.replace(/\s+/g, ''); return /^[A-Za-z0-9_\-.~:]{200,}$/.test(t) ? t : null;
}
chrome.contextMenus.onClicked.addListener(async (info) => {
  const text = info.selectionText || info.linkUrl || '';
  if (info.menuItemId === 'vault') return open('vault');
  if (info.menuItemId === 'open-sealed') { const e = envelope(text); return e ? open('index', '#e=' + e) : open('index', '#notsealed'); }
  if (info.menuItemId === 'lookup') return open('lookup', '#q=' + encodeURIComponent(text.trim().slice(0, 200)));
  if (info.menuItemId === 'journal') { await chrome.storage.session.set({ journal: text.slice(0, 20000) }); return open('notebook'); }
});
