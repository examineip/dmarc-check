# dmarc-check

Can someone send email pretending to be this domain?

SPF, DMARC and DKIM, read the way receiving mail servers actually read them, including three
rules that simple checkers get wrong.

One file, no dependencies. Works in Node 18+ and the browser, over DNS-over-HTTPS.

```js
const dmarc = require('./dmarc-check');

const r = await dmarc.check('github.com');
r.verdict;              // 'partial'  (p=quarantine)
r.spf.topLevelLookups;  // 8
r.spf.lookups;          // 10  <- what receivers actually count
r.findings;             // ['spf-near-lookup-limit']
```

## The three things simple checkers get wrong

**The SPF 10-lookup limit is counted across the whole include tree.** RFC 7208 §4.6.4 caps DNS
lookups at ten for the *entire* evaluation. Every `include:` brings its own lookups with it.
github.com's record shows 8, but the records behind two of its includes add one each, for a
real total of **10** — exactly at the limit, and under-reported by two if you count only the
top-level record. Add one more ordinary include and the real count is 11 while a top-level count
still says 9. Past ten, receivers return PermError and the SPF is simply void.
(The story of how the site's own checker got this wrong first:
[My SPF checker said GitHub was at 8 of 10 DNS lookups. The real number is 10.](https://dev.to/examineip/my-spf-checker-said-github-was-at-8-of-10-dns-lookups-the-real-number-is-10-b6e))

**Two records is not "use the first one".** Two SPF records is a PermError. Two DMARC records
means DMARC is **not applied at all** (RFC 7489 §6.6.3). A checker that takes the first record
reports a domain with no working policy as protected.

**Subdomains inherit.** A subdomain with no `_dmarc` record of its own is governed by the
domain above it — through `sp=` if that is set, otherwise `p=`. Checking only
`_dmarc.<domain>` calls every subdomain of a protected domain unprotected. It can also run the
other way: github.com itself is `p=quarantine`, but its `sp=reject` gives `docs.github.com` a
*stricter* policy than its parent's.

The parent lookup walks up the name one label at a time, stopping before the top-level domain,
which is the approach DMARCbis takes — it needs no public suffix list.

## Verdicts

| verdict | meaning |
|---|---|
| `protected` | `p=reject`, applied to all mail. |
| `partial` | `p=quarantine`, or `p=reject` with `pct` below 100. |
| `monitoring` | `p=none`. Failures are reported, and the mail is **delivered anyway** — for what reaches the inbox, the same as no DMARC. |
| `spoofable` | No DMARC, duplicate records, or a record with no usable policy. |
| `unknown` | The DMARC lookup itself failed. Never reported as `spoofable`: a failed lookup is not evidence. |

The headline verdict follows DMARC, because DMARC is what tells a receiver to act. SPF and DKIM
are what DMARC checks, and they are reported alongside.

**SPF** (`r.spf.verdict`): `fail` (`-all`), `softfail` (`~all`), `neutral` (`?all` or no
`all`), `open` (`+all` or a bare `all` — anyone may send), `missing`, and three PermErrors:
`permerror-lookups`, `permerror-multiple`, `permerror-include` (an include of a domain that has
no SPF record).

**Findings** add detail: `subdomains-unprotected` (`sp=none` under an enforcing policy),
`dmarc-inherited-from-<domain>`, `spf-near-lookup-limit` (9 or 10), `spf-ptr-deprecated`,
`spf-plus-all`, `dmarc-multiple-records`.

Also handled: `redirect=` is followed when there is no `all`, and **ignored — neither followed
nor counted — when there is one** (RFC 7208 §6.1). An invalid `p=` with a valid `rua` is treated
as `p=none` (RFC 7489 §6.6.3). Macro includes (`%{d}`) are counted but cannot be expanded without
a sender, and are listed so you can see them. Include loops are detected.

## DKIM

DKIM selectors cannot be listed from DNS, so this probes the names common providers use
(`google`, `selector1`, `k1`, `s1` and so on). **A miss proves nothing** — the result reports how
many selectors were tried, not that DKIM is absent.

## API

| call | returns |
|---|---|
| `check(domain, opts)` | Promise of `{ verdict, findings, spf, dmarc, dkim, mx }`. Accepts an email address or URL. |
| `spf(domain, resolver)` | The SPF result with the full include tree and recursive lookup count. |
| `dmarc(domain, resolver)` | The governing DMARC record, where it was found, and the effective policy. |
| `parseSpf(record)` / `parseDmarc(record)` | One record, without any lookups. |
| `makeResolver(opts)` | The DoH resolver. Replace it to use your own DNS. |

`opts.fetch` replaces the global `fetch`; `opts.resolver` replaces DNS entirely; `opts.dkim:
false` skips selector probing; `opts.selectors` supplies your own list.

A TXT record over 255 bytes arrives as several quoted chunks. They are joined with **nothing**
between them — joining with a space, the natural mistake, corrupts the record.

## Tests

```
node tests/run.js      # 42 checks, offline
node tests/live.js     # the real DNS - not run in CI
```

Two halves. `tests/fixtures.json` holds real DNS responses **captured on the date recorded in
the file**, with every SPF include followed — regression fixtures, not a live check; records
change. The rest are synthetic zones that pin down each RFC rule on its own.

The suite was checked against three deliberately broken versions of the library — lookups
counted at the top level only, the first of several DMARC records used, no parent inheritance —
and fails on each.

## Live version

**https://tools.examineip.com/dmarc-checker/**

## Licence

MIT
