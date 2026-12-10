// Bundles the Worker into relay/dist/worker.js (one file, no Node APIs).
import * as esbuild from 'esbuild';
await esbuild.build({ entryPoints: ['relay/worker.js'], outfile: 'relay/dist/worker.js', bundle: true, format: 'esm', platform: 'neutral', target: 'es2022', minify: true, legalComments: 'none', logLevel: 'warning', mainFields: ['module', 'main'], conditions: ['worker', 'browser'] });
console.log('relay/dist/worker.js');
