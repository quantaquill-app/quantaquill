const G = [
  ['Private', [['vault', 'Quantum Vault', 'seal any file'], ['notebook', 'Journal', 'encrypted notes'], ['rooms', 'Whisper', 'rooms only members read'], ['capsule', 'Capsule', 'letters that open on a date']]],
  ['Quantum', [['keys', 'Keys', 'create · unlock · backup'], ['sign', 'Sign', 'files · releases · witness'], ['notary', 'Notary', 'check proofs by block time'], ['lookup', 'Lookup', 'address · hash · transaction'], ['messages', 'Messages', 'read and write sealed'], ['agent', 'Agent', 'agent keys · signed answers'], ['check', 'Safe Check', 'is a wallet exposed?'], ['quantum', 'Post-quantum', 'score · check']]],
  ['Learn', [['how', 'Lab', 'how a message travels'], ['security', 'Proof', 'what we use, and the limits'], ['status', 'Status', 'live chain checks']]],
];
document.getElementById('ver').textContent = 'v' + chrome.runtime.getManifest().version;
const nav = document.getElementById('tools');
for (const [g, items] of G) {
  const h = document.createElement('h5'); h.textContent = g; nav.append(h);
  for (const [p, name, sub] of items) {
    const b = document.createElement('button'); const n = document.createElement('b'); n.textContent = name; const s = document.createElement('span'); s.textContent = sub; b.append(n, s);
    b.addEventListener('click', () => { chrome.tabs.create({ url: chrome.runtime.getURL(p + '.html') }); window.close(); });
    nav.append(b);
  }
}
