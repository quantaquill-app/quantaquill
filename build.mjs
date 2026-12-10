import * as esbuild from 'esbuild';
import fs from 'fs';
const out = 'dist';
fs.rmSync(out, { recursive: true, force: true }); fs.mkdirSync(out + '/ort', { recursive: true }); fs.mkdirSync(out + '/fonts', { recursive: true });
const common = { bundle: true, format: 'esm', platform: 'browser', target: 'es2022', minify: true, legalComments: 'none', logLevel: 'warning',
  define: { 'process.env.NODE_ENV': '"production"' }, alias: { '@huggingface/transformers': './node_modules/@huggingface/transformers/dist/transformers.web.js' } };
await esbuild.build({ ...common, entryPoints: ['src/app.js'], outfile: out + '/app.js' });
await esbuild.build({ ...common, entryPoints: ['src/ai-worker.js'], outfile: out + '/worker.js' });
// Quantum CLI: one file for Node.js 20+, served at quantaquill.com/quill.mjs and listed in build.json like everything else.
await esbuild.build({ entryPoints: ['cli/quill.mjs'], outfile: out + '/quill.mjs', bundle: true, format: 'esm', platform: 'node', target: 'node20', minify: false, legalComments: 'none', logLevel: 'warning', banner: { js: '#!/usr/bin/env node' } });
for (const f of fs.readdirSync('node_modules/onnxruntime-web/dist').filter((f) => /^ort-wasm-simd-threaded(\.jsep)?\.(wasm|mjs)$/.test(f))) fs.copyFileSync('node_modules/onnxruntime-web/dist/' + f, out + '/ort/' + f);
const F = { 'newsreader-500': 'newsreader/files/newsreader-latin-500-normal', 'newsreader-500i': 'newsreader/files/newsreader-latin-500-italic', 'schibsted-400': 'schibsted-grotesk/files/schibsted-grotesk-latin-400-normal', 'schibsted-600': 'schibsted-grotesk/files/schibsted-grotesk-latin-600-normal', 'spline-400': 'spline-sans-mono/files/spline-sans-mono-latin-400-normal' };
for (const [k, v] of Object.entries(F)) fs.copyFileSync(`node_modules/@fontsource/${v}.woff2`, `${out}/fonts/${k}.woff2`);
for (const f of ['style.css', 'sw.js', 'og.png', 'robots.txt', 'sitemap.xml']) fs.copyFileSync('web/' + f, out + '/' + f);
// Version tags on app.js and style.css, so browsers never pair a new page with old code.
import { createHash } from 'crypto';
const tag = (f) => createHash('sha256').update(fs.readFileSync(out + '/' + f)).digest('hex').slice(0, 10);
const html = fs.readFileSync('web/index.html', 'utf8').replace('href="style.css"', `href="style.css?v=${tag('style.css')}"`).replace('src="app.js"', `src="app.js?v=${tag('app.js')}"`);
fs.writeFileSync(out + '/index.html', html);
fs.writeFileSync(out + '/.nojekyll', '');
// ZK holder pass: proof library, circuit and verification key (see circuits/ and zk/README.md)
fs.mkdirSync(out + '/zk', { recursive: true });
fs.copyFileSync('node_modules/snarkjs/build/snarkjs.min.js', out + '/zk/snarkjs.min.js');
for (const f of ['quillpass.wasm', 'quillpass.zkey', 'quillpass.vkey.json']) fs.copyFileSync('zk/' + f, out + '/zk/' + f);
// Clean URLs: every page path serves the same app (quantaquill.com/notebook, /ai, ...).
for (const r of ['ai', 'notebook', 'rooms', 'capsule', 'keys', 'how', 'security', 'faq', 'bench', 'holders', 'notary', 'quantum', 'vault', 'sign', 'check', 'lookup', 'agent', 'messages', 'cli', 'status', 'relay']) fs.writeFileSync(out + '/' + r + '.html', html);
fs.mkdirSync(out + '/relay', { recursive: true });
for (const r of ['index', 'build', 'agents', 'directory', 'api', 'agent']) fs.writeFileSync(out + '/relay/' + r + '.html', html);
fs.writeFileSync(out + '/404.html', html);
// Build manifest: SHA-256 of every shipped file, so anyone can rebuild from source and compare.
import crypto from 'crypto';
const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
const files = {};
for (const f of fs.readdirSync(out, { recursive: true }).sort()) { const p = out + '/' + f; if (fs.statSync(p).isFile()) files[f] = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'); }
fs.writeFileSync(out + '/build.json', JSON.stringify({ name: pkg.name, version: pkg.version, files }, null, 1));
for (const f of fs.readdirSync(out, { recursive: true })) { const s = fs.statSync(out + '/' + f); if (s.isFile()) console.log((s.size / 1024).toFixed(0).padStart(7) + ' KB  ' + f); }
