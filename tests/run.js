'use strict';
// node tests/run.js
//
// Two halves. Real records captured from DNS (tests/fixtures.json, dated in the
// file - regression fixtures, not a live check), and synthetic zones that pin
// down each RFC rule on its own, including the ones a naive checker gets wrong:
// SPF lookups counted recursively, duplicate records, and DMARC inheritance.

const path = require('path');
const assert = require('assert');
const m = require(path.join(__dirname, '..', 'dmarc-check.js'));
const FX = require(path.join(__dirname, 'fixtures.json')).responses;

let passed = 0;
const failures = [];
const pending = [];

function check(label, fn) {
  const fail = (e) => failures.push(`${label}\n    ${String(e.message).split('\n').join('\n    ')}`);
  try {
    const r = fn();
    if (r && typeof r.then === 'function') { pending.push(r.then(() => { passed++; }, fail)); return; }
    passed++;
  } catch (e) { fail(e); }
}

// Answers from the captured fixtures, through the library's real DoH resolver.
function fixtureFetch(url) {
  const u = new URL(url);
  const k = u.searchParams.get('name').toLowerCase().replace(/\.$/, '') + '|' + u.searchParams.get('type');
  const body = FX[k];
  if (!body) { return Promise.reject(new Error('no fixture for ' + k)); }
  return Promise.resolve({ ok: true, json: () => Promise.resolve(body) });
}
const real = (d) => m.check(d, { fetch: fixtureFetch, dkim: false });

// A synthetic zone: name -> array of TXT strings, 'NX' (no such name) or 'ERR'.
function zone(map) {
  const asked = [];
  return {
    asked,
    txt(name) {
      asked.push(name.toLowerCase());
      const v = map[name.toLowerCase()];
      if (v === 'ERR') { return Promise.resolve({ status: 'error' }); }
      if (v === undefined || v === 'NX') { return Promise.resolve({ status: 'nxdomain', txt: [] }); }
      return Promise.resolve({ status: 'ok', txt: v });
    },
    mxCount() { return Promise.resolve(1); }
  };
}
const spfOf = (map, d = 'example.test') => m.spf(d, zone(map));
const dmarcOf = (map, d = 'example.test') => m.dmarc(d, zone(map));

// ===========================================================================
// 1. Real records
// ===========================================================================
check('github.com: 8 lookups visible, 10 real - counted across the include tree', () =>
  real('github.com').then((r) => {
    assert.strictEqual(r.spf.topLevelLookups, 8);
    assert.strictEqual(r.spf.lookups, 10);
    assert.deepStrictEqual(r.spf.errors, []);
    assert.strictEqual(r.spf.verdict, 'softfail', '10 is AT the limit, not over it');
    assert.ok(r.findings.includes('spf-near-lookup-limit'));
  }));

check('paypal.com and microsoft.com: the recursive total exceeds the visible count', () =>
  Promise.all([real('paypal.com'), real('microsoft.com')]).then(([p, ms]) => {
    assert.strictEqual(p.spf.lookups, 9);
    assert.strictEqual(ms.spf.topLevelLookups, 5);
    assert.strictEqual(ms.spf.lookups, 7);
  }));

check('google.com: _spf.google.com is flattened, so the include costs one lookup', () =>
  real('google.com').then((r) => {
    assert.strictEqual(r.spf.lookups, 1);
    assert.strictEqual(r.verdict, 'protected');
  }));

check('example.com: "v=spf1 -all" is zero lookups and a hard fail', () =>
  real('example.com').then((r) => {
    assert.strictEqual(r.spf.lookups, 0);
    assert.strictEqual(r.spf.verdict, 'fail');
  }));

check('github.com is quarantine -> partial', () =>
  real('github.com').then((r) => { assert.strictEqual(r.verdict, 'partial'); }));

check('docs.github.com inherits sp=reject - STRICTER than github.com\'s own p=quarantine', () =>
  real('docs.github.com').then((r) => {
    assert.strictEqual(r.dmarc.inherited, true);
    assert.strictEqual(r.dmarc.foundAt, 'github.com');
    assert.strictEqual(r.dmarc.p, 'quarantine');
    assert.strictEqual(r.dmarc.effectivePolicy, 'reject');
    assert.strictEqual(r.verdict, 'protected');
  }));

check('mail.google.com inherits p=reject when the parent sets no sp=', () =>
  real('mail.google.com').then((r) => {
    assert.strictEqual(r.dmarc.foundAt, 'google.com');
    assert.strictEqual(r.dmarc.effectivePolicy, 'reject');
    assert.strictEqual(r.verdict, 'protected');
  }));

// ===========================================================================
// 2. SPF lookup counting, rule by rule
// ===========================================================================
check('over the limit only when counted recursively -> PermError', () => {
  // 6 visible lookups, but each include carries 1 more: 6 + 5 = 11 > 10.
  const map = { 'example.test': ['v=spf1 a include:i1.test include:i2.test include:i3.test include:i4.test include:i5.test -all'] };
  for (let i = 1; i <= 5; i++) { map[`i${i}.test`] = [`v=spf1 exists:x${i}.test -all`]; }
  return spfOf(map).then((r) => {
    assert.strictEqual(r.topLevelLookups, 6);
    assert.strictEqual(r.lookups, 11);
    assert.strictEqual(r.verdict, 'permerror-lookups');
  });
});

check('exactly 10 is still valid', () => {
  const t = Array.from({ length: 10 }, (_, i) => `exists:e${i}.test`).join(' ');
  return spfOf({ 'example.test': [`v=spf1 ${t} -all`] }).then((r) => {
    assert.strictEqual(r.lookups, 10);
    assert.strictEqual(r.verdict, 'fail');
  });
});

check('a, mx, ptr, exists and include count; ip4, ip6 and all do not', () =>
  spfOf({
    'example.test': ['v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx a:x.test mx:y.test/24 ptr exists:z.test include:inc.test -all'],
    'inc.test': ['v=spf1 ip4:198.51.100.0/24 -all']
  }).then((r) => { assert.strictEqual(r.lookups, 7); }));   // a, mx, a:, mx:, ptr, exists, include

check('an include loop is detected instead of recursing forever', () =>
  spfOf({
    'example.test': ['v=spf1 include:a.test -all'],
    'a.test': ['v=spf1 include:b.test -all'],
    'b.test': ['v=spf1 include:a.test -all']
  }).then((r) => { assert.ok(r.errors.some((e) => e.code === 'loop'), JSON.stringify(r.errors)); }));

check('including a domain with no SPF record is a PermError', () =>
  spfOf({ 'example.test': ['v=spf1 include:nothing.test -all'] })
    .then((r) => { assert.strictEqual(r.verdict, 'permerror-include'); }));

check('redirect is followed when there is no "all", and its "all" applies', () =>
  spfOf({
    'example.test': ['v=spf1 redirect=_spf.example.test'],
    '_spf.example.test': ['v=spf1 ip4:192.0.2.1 -all']
  }).then((r) => {
    assert.strictEqual(r.lookups, 1);
    assert.strictEqual(r.all, '-');
    assert.strictEqual(r.verdict, 'fail');
  }));

check('redirect is IGNORED - not followed, not counted - when "all" is present (RFC 7208 6.1)', () => {
  const z = zone({
    'example.test': ['v=spf1 ~all redirect=_spf.example.test'],
    '_spf.example.test': ['v=spf1 -all']
  });
  return m.spf('example.test', z).then((r) => {
    assert.strictEqual(r.lookups, 0);
    assert.strictEqual(r.all, '~');
    assert.ok(!z.asked.includes('_spf.example.test'), 'should not have been queried');
  });
});

check('a macro include is counted but cannot be followed', () =>
  spfOf({ 'example.test': ['v=spf1 include:%{d}._spf.example.test -all'] }).then((r) => {
    assert.strictEqual(r.lookups, 1);
    assert.strictEqual(r.macros.length, 1);
    assert.deepStrictEqual(r.errors, []);
  }));

check('two SPF records is a PermError, not "use the first one"', () =>
  spfOf({ 'example.test': ['v=spf1 -all', 'v=spf1 include:x.test ~all'] })
    .then((r) => { assert.strictEqual(r.verdict, 'permerror-multiple'); }));

check('qualifiers: +all is open, ?all and no all are neutral', () =>
  Promise.all([
    spfOf({ 'example.test': ['v=spf1 +all'] }),
    spfOf({ 'example.test': ['v=spf1 all'] }),
    spfOf({ 'example.test': ['v=spf1 ?all'] }),
    spfOf({ 'example.test': ['v=spf1 ip4:192.0.2.1'] })
  ]).then(([plus, bare, q, none]) => {
    assert.strictEqual(plus.verdict, 'open');
    assert.strictEqual(bare.verdict, 'open', 'a bare "all" has the implicit + qualifier');
    assert.strictEqual(q.verdict, 'neutral');
    assert.strictEqual(none.verdict, 'neutral');
  }));

check('non-SPF TXT records next to SPF are ignored', () =>
  spfOf({ 'example.test': ['google-site-verification=abc', 'v=spf1 -all', 'v=spf10 nonsense'] })
    .then((r) => { assert.strictEqual(r.verdict, 'fail'); }));

check('no SPF record -> missing; failed lookup -> lookup-failed, not missing', () =>
  Promise.all([spfOf({}), spfOf({ 'example.test': 'ERR' })]).then(([a, b]) => {
    assert.strictEqual(a.verdict, 'missing');
    assert.strictEqual(b.verdict, 'lookup-failed');
  }));

// ===========================================================================
// 3. DMARC
// ===========================================================================
check('two DMARC records -> NO policy applies (RFC 7489 6.6.3), not the first one', () =>
  dmarcOf({ '_dmarc.example.test': ['v=DMARC1; p=reject', 'v=DMARC1; p=none'] }).then((d) => {
    assert.strictEqual(d.verdict, 'invalid-multiple');
  }));

check('...and check() calls that spoofable', () =>
  m.check('example.test', {
    resolver: zone({ 'example.test': ['v=spf1 -all'], '_dmarc.example.test': ['v=DMARC1; p=reject', 'v=DMARC1; p=reject'] }),
    dkim: false
  }).then((r) => {
    assert.strictEqual(r.verdict, 'spoofable');
    assert.ok(r.findings.includes('dmarc-multiple-records'));
  }));

const POL = [
  ['v=DMARC1; p=none; rua=mailto:r@example.test', 'monitoring'],
  ['v=DMARC1; p=quarantine', 'quarantine'],
  ['v=DMARC1; p=reject; pct=50', 'reject-partial'],
  ['v=DMARC1; p=reject; pct=100', 'reject'],
  ['v=DMARC1; p=reject', 'reject']
];
for (const [rec, want] of POL) {
  check(`${rec} -> ${want}`, () =>
    dmarcOf({ '_dmarc.example.test': [rec] }).then((d) => { assert.strictEqual(d.verdict, want); }));
}

check('invalid p= with a valid rua is treated as p=none (RFC 7489 6.6.3)', () =>
  dmarcOf({ '_dmarc.example.test': ['v=DMARC1; p=bogus; rua=mailto:r@example.test'] })
    .then((d) => { assert.strictEqual(d.verdict, 'monitoring'); }));

check('invalid p= with no rua is unusable', () =>
  dmarcOf({ '_dmarc.example.test': ['v=DMARC1; p=bogus'] })
    .then((d) => { assert.strictEqual(d.verdict, 'invalid'); }));

check('sp=none under p=reject is flagged: subdomains are spoofable', () =>
  m.check('example.test', {
    resolver: zone({ 'example.test': ['v=spf1 -all'], '_dmarc.example.test': ['v=DMARC1; p=reject; sp=none'] }),
    dkim: false
  }).then((r) => {
    assert.strictEqual(r.verdict, 'protected');
    assert.ok(r.findings.includes('subdomains-unprotected'));
  }));

check('a subdomain inherits sp= from the parent', () =>
  dmarcOf({ '_dmarc.example.test': ['v=DMARC1; p=reject; sp=none'] }, 'shop.example.test').then((d) => {
    assert.strictEqual(d.inherited, true);
    assert.strictEqual(d.effectivePolicy, 'none');
    assert.strictEqual(d.verdict, 'monitoring');
  }));

check('a subdomain\'s own record beats the parent\'s', () =>
  dmarcOf({
    '_dmarc.shop.example.test': ['v=DMARC1; p=none'],
    '_dmarc.example.test': ['v=DMARC1; p=reject']
  }, 'shop.example.test').then((d) => {
    assert.strictEqual(d.inherited, false);
    assert.strictEqual(d.verdict, 'monitoring');
  }));

check('the tree walk never queries _dmarc at the top-level domain', () => {
  const z = zone({});
  return m.dmarc('a.b.example.test', z).then(() => {
    assert.ok(!z.asked.includes('_dmarc.test'), JSON.stringify(z.asked));
    assert.ok(z.asked.includes('_dmarc.example.test'));
  });
});

check('tag names are case-insensitive, and a repeated tag keeps its first value', () => {
  const d = m.parseDmarc('v=DMARC1; P=Reject; p=none; PCT=25');
  assert.strictEqual(d.p, 'reject');
  assert.strictEqual(d.pct, 25);
});

check('pct defaults to 100 and is clamped to 0..100', () => {
  assert.strictEqual(m.parseDmarc('v=DMARC1; p=reject').pct, 100);
  assert.strictEqual(m.parseDmarc('v=DMARC1; p=reject; pct=250').pct, 100);
  assert.strictEqual(m.parseDmarc('v=DMARC1; p=reject; pct=-5').pct, 0);
});

check('"v=DMARC10" or a DMARC record lacking v= first is not DMARC', () =>
  Promise.all([
    dmarcOf({ '_dmarc.example.test': ['v=DMARC10; p=reject'] }),
    dmarcOf({ '_dmarc.example.test': ['p=reject; v=DMARC1'] })
  ]).then(([a, b]) => {
    assert.strictEqual(a.verdict, 'missing');
    assert.strictEqual(b.verdict, 'missing');
  }));

check('a failed DMARC lookup gives "unknown", never "spoofable"', () =>
  m.check('example.test', { resolver: zone({ '_dmarc.example.test': 'ERR' }), dkim: false })
    .then((r) => { assert.strictEqual(r.verdict, 'unknown'); }));

// ===========================================================================
// 4. TXT presentation, DKIM, input
// ===========================================================================
check('quoted TXT chunks are joined with NOTHING between them', () => {
  assert.strictEqual(m.txtData('"v=spf1 include:a.test " "include:b.test -all"'),
                     'v=spf1 include:a.test include:b.test -all');
  assert.strictEqual(m.txtData('"v=DMARC1; p=re" "ject"'), 'v=DMARC1; p=reject');
});

check('bare TXT (as dns.google returns it) is passed through', () => {
  assert.strictEqual(m.txtData('v=spf1 -all'), 'v=spf1 -all');
});

check('an escaped quote inside a chunk survives', () => {
  assert.strictEqual(m.txtData('"a\\"b"'), 'a"b');
});

check('DKIM probing finds the published selectors and says how many it tried', () =>
  m.dkim('example.test', zone({
    'google._domainkey.example.test': ['v=DKIM1; k=rsa; p=MIIBIjAN'],
    'selector1._domainkey.example.test': ['k=rsa; p=MIGfMA0']
  })).then((r) => {
    assert.deepStrictEqual(r.found.sort(), ['google', 'selector1']);
    assert.strictEqual(r.probed, m.DKIM_SELECTORS.length);
  }));

check('an email address is accepted and cleaned to its domain', () => {
  assert.strictEqual(m.cleanDomain('Someone@Example.COM'), 'example.com');
  assert.strictEqual(m.cleanDomain('https://example.com:443/path?q#f'), 'example.com');
});

check('junk is rejected rather than queried', () =>
  m.check('not a domain', { resolver: zone({}) }).then(
    () => { throw new Error('should have rejected'); },
    (e) => { assert.ok(/not a domain/.test(e.message)); }));

// ===========================================================================
Promise.all(pending).then(() => {
  console.log(`${passed} passed, ${failures.length} failed`);
  if (failures.length) {
    console.log('');
    for (const f of failures) { console.log('  FAIL  ' + f); }
    process.exit(1);
  }
});
