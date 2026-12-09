#!/usr/bin/env node
// Security tests for the Tasks extension: one command, exit code 0 only if every check passes.
//   node security/run.mjs                 static + browser checks
//   node security/run.mjs --static-only   just the checks that read the code
//   node security/run.mjs --only NAME,... only the named browser checks (static checks always run)
//   node security/run.mjs --root DIR      test the index.html in DIR (default: the repository)
//   node security/run.mjs --json FILE     also write the results as JSON
//   node security/run.mjs --print-pins    print the hashes of the reviewed functions (after a reviewed change)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runStatic, fnHash } from './static.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const opt = (k) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : null; };
const root = path.resolve(opt('--root') || path.join(here, '..', '..'));
const pins = JSON.parse(fs.readFileSync(path.join(here, 'pinned.json'), 'utf8'));

const { results, fnSources } = runStatic(root, pins.functions);
if (argv.includes('--print-pins')) {
  const out = {}; for (const [k, v] of Object.entries(fnSources)) out[k] = v.length === 1 ? fnHash(v[0]) : null;
  console.log(JSON.stringify(out, null, 2)); process.exit(0);
}
if (!argv.includes('--static-only')) {
  const { runBrowser } = await import('./browser.mjs');
  const only = opt('--only') ? opt('--only').split(',') : null;
  results.push(...await runBrowser(root, { only }));
}
let failed = 0;
for (const r of results) {
  console.log((r.ok ? 'PASS  ' : 'FAIL  ') + r.name + (r.note ? '  (' + r.note + ')' : ''));
  if (!r.ok) { failed++; r.problems.slice(0, 25).forEach(p => console.log('        - ' + p)); if (r.problems.length > 25) console.log(`        … and ${r.problems.length - 25} more`); }
}
console.log(`\n${results.length - failed} of ${results.length} checks passed` + (failed ? `; ${failed} FAILED` : ''));
if (opt('--json')) fs.writeFileSync(opt('--json'), JSON.stringify(results, null, 2));
process.exit(failed ? 1 : 0);
