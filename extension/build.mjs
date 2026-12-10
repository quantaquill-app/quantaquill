// Builds the browser extension from dist/ (run `npm run build` first): node extension/build.mjs → dist-ext/
import fs from 'fs';
const out = 'dist-ext', src = 'dist';
if (!fs.existsSync(src + '/app.js')) { console.error('Run npm run build first.'); process.exit(1); }
fs.rmSync(out, { recursive: true, force: true });
const skip = new Set(['sw.js', 'quill.mjs', '404.html', 'robots.txt', 'sitemap.xml', '.nojekyll', 'og.png']);
fs.cpSync(src, out, { recursive: true, filter: (p) => !skip.has(p.slice(src.length + 1)) });
// app.js: share links point at quantaquill.com, no service worker, page paths are files, a plain note about wallets
const W = 'Wallets can’t connect inside the extension. Open this tool on quantaquill.com for on-chain steps.';
const rep = [
  ['location.origin+"/holders#pass="', '"https://quantaquill.com/holders#pass="'],
  ['location.origin+"/quantum#claim="', '"https://quantaquill.com/quantum#claim="'],
  ['location.origin+"/"', '"https://quantaquill.com/"'],
  ['location.href="/keys"', 'location.href="/keys.html"'],
  ['location.href="/"', 'location.href="/index.html"'],
  ['navigator.serviceWorker.register("sw.js")', 'Promise.reject()'],
  ['No browser wallet found. Open this page in a browser with a wallet extension.', W],
  ['No browser wallet found. Open this page in a browser with the wallet that holds this address.', W],
  ['No browser wallet found. Paste an address instead.', 'Wallets can’t connect inside the extension. Paste an address instead.'],
];
let app = fs.readFileSync(out + '/app.js', 'utf8');
for (const [a, b] of rep) { if (!app.includes(a)) { console.error('Not found in app.js: ' + a); process.exit(1); } app = app.split(a).join(b); }
fs.writeFileSync(out + '/app.js', app);
// pages: load shim.js first; app.js without the version tag
for (const f of fs.readdirSync(out).filter((f) => f.endsWith('.html'))) {
  const h = fs.readFileSync(out + '/' + f, 'utf8').replace(/<script type="module" src="app\.js[^"]*"><\/script>/, '<script src="shim.js"></script><script type="module" src="app.js"></script>').replace(/href="style\.css\?v=[^"]*"/, 'href="style.css"');
  if (!h.includes('shim.js')) { console.error('No app.js script tag in ' + f); process.exit(1); }
  fs.writeFileSync(out + '/' + f, h);
}
for (const f of ['manifest.json', 'background.js', 'shim.js', 'popup.html', 'popup.css', 'popup.js']) fs.copyFileSync('extension/' + f, out + '/' + f);
fs.cpSync('extension/icons', out + '/icons', { recursive: true });
const m = JSON.parse(fs.readFileSync(out + '/manifest.json', 'utf8')), pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
if (m.version !== pkg.version) { console.error(`manifest version ${m.version} ≠ package ${pkg.version}`); process.exit(1); }
let n = 0, size = 0; for (const f of fs.readdirSync(out, { recursive: true })) { const s = fs.statSync(out + '/' + f); if (s.isFile()) { n++; size += s.size; } }
console.log(`dist-ext: ${n} files, ${(size / 1048576).toFixed(1)} MB · version ${m.version}`);
