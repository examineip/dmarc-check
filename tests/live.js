'use strict';
// node tests/live.js - the real DNS, not run in CI.
const path = require('path');
const m = require(path.join(__dirname, '..', 'dmarc-check.js'));
const CASES = [['github.com', 'partial'], ['docs.github.com', 'protected'], ['cloudflare.com', 'protected']];
let bad = 0;
Promise.all(CASES.map(([d, want]) => m.check(d).then((r) => {
  const ok = r.verdict === want;
  if (!ok) { bad++; }
  console.log(`${ok ? 'ok  ' : 'DIFF'}  ${d.padEnd(18)} ${r.verdict.padEnd(11)} SPF ${r.spf.verdict} (${r.spf.lookups} lookups)  DKIM ${r.dkim.found.join(',') || '-'}`);
}))).then(() => { console.log(bad ? `\n${bad} changed - the world may have moved` : '\nall as expected'); process.exit(bad ? 1 : 0); });
