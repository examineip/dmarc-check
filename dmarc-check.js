/*!
 * dmarc-check — can someone send email pretending to be this domain?
 * SPF with the lookup limit counted RECURSIVELY, DMARC with parent-domain
 * inheritance and duplicate-record handling, and DKIM selector probing.
 * Works in Node 18+ (require) and the browser (window.dmarcCheck). No dependencies.
 * MIT licence — https://github.com/examineip/dmarc-check
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.dmarcCheck = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var DOH = 'https://dns.google/resolve';
  var TYPE_TXT = 16;
  var TYPE_MX = 15;
  var SPF_LOOKUP_LIMIT = 10;   /* RFC 7208 section 4.6.4 */
  var MAX_DEPTH = 12;          /* guard against pathological include chains */

  /* Selectors cannot be listed from DNS. These are the ones common providers
     use; a miss proves nothing, and the result says so. */
  var DKIM_SELECTORS = ['google', 'default', 'selector1', 'selector2', 'k1', 'k2',
                        'dkim', 'mail', 's1', 's2', 'zoho', 'protonmail',
                        'mandrill', 'fm1', 'everlytickey1', 'hs1'];

  /* ------------------------------------------------------------------ DNS */

  /**
   * A TXT record's data as one string. Resolvers disagree on presentation:
   * Google returns the text bare, others return it quoted, and a record longer
   * than 255 bytes arrives as several quoted chunks that must be joined with
   * NOTHING between them - joining with a space corrupts the record.
   */
  function txtData(data) {
    var s = String(data == null ? '' : data);
    var chunks = s.match(/"(?:[^"\\]|\\.)*"/g);
    if (chunks) {
      return chunks.map(function (c) { return c.slice(1, -1).replace(/\\(.)/g, '$1'); }).join('');
    }
    return s;
  }

  /**
   * Build a resolver over DoH JSON. Resolves to:
   *   { status: 'ok', txt: [...] }       records (possibly none)
   *   { status: 'nxdomain', txt: [] }    the name does not exist
   *   { status: 'error' }                could not find out
   * The distinction matters: "no record" is a finding, "lookup failed" is not.
   */
  function makeResolver(opts) {
    opts = opts || {};
    var f = opts.fetch || (typeof fetch === 'function' ? fetch : null);
    var base = opts.doh || DOH;
    var cache = {};

    function query(name, type) {
      var key = name.toLowerCase() + '|' + type;
      if (cache[key]) { return cache[key]; }
      if (!f) { return Promise.resolve({ status: 'error' }); }
      var url = base + '?name=' + encodeURIComponent(name) + '&type=' + type;
      cache[key] = Promise.resolve()
        .then(function () { return f(url, { headers: { Accept: 'application/dns-json' } }); })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) {
          if (!j) { return { status: 'error' }; }
          if (j.Status === 3) { return { status: 'nxdomain', answers: [] }; }
          if (j.Status !== 0) { return { status: 'error' }; }
          return { status: 'ok', answers: j.Answer || [] };
        })
        .catch(function () { return { status: 'error' }; });
      return cache[key];
    }

    return {
      txt: function (name) {
        return query(name, 'TXT').then(function (r) {
          if (r.status === 'error') { return r; }
          return {
            status: r.status,
            txt: r.answers.filter(function (a) { return a.type === TYPE_TXT; })
                          .map(function (a) { return txtData(a.data); })
          };
        });
      },
      mxCount: function (name) {
        return query(name, 'MX').then(function (r) {
          if (r.status === 'error') { return null; }
          return r.answers.filter(function (a) { return a.type === TYPE_MX; }).length;
        });
      }
    };
  }

  /* ------------------------------------------------------------------ SPF */

  function isSpf(rec) { return /^v=spf1(\s|$)/i.test(rec); }

  /**
   * Parse one SPF record's terms. Does not follow includes - see spf().
   */
  function parseSpf(rec) {
    var terms = String(rec).trim().split(/\s+/).slice(1);
    var out = { all: null, lookups: [], includes: [], redirect: null, hasPtr: false, macros: [] };

    terms.forEach(function (tok) {
      var q = '+';
      var t = tok;
      if (/^[-~?+]/.test(t)) { q = t.charAt(0); t = t.slice(1); }
      var lower = t.toLowerCase();

      if (lower === 'all') { out.all = q; return; }

      var m = lower.match(/^(include|exists)[:](.+)$/);
      if (m) {
        out.lookups.push(m[1]);
        if (m[1] === 'include') { out.includes.push(t.slice(8)); }
        if (/%/.test(m[2])) { out.macros.push(t); }
        return;
      }
      m = lower.match(/^redirect=(.+)$/);
      if (m) { out.redirect = t.slice(9); return; }   /* counted in spf(), only if honoured */
      if (/^(a|mx)([:\/]|$)/.test(lower)) { out.lookups.push(lower.match(/^(a|mx)/)[1]); return; }
      if (/^ptr(:|$)/.test(lower)) { out.lookups.push('ptr'); out.hasPtr = true; return; }
    });
    return out;
  }

  /**
   * Evaluate a domain's SPF, following every include and redirect, and count
   * DNS lookups the way RFC 7208 does: ACROSS the whole tree, not per record.
   *
   * Counting only the top-level record is the common mistake. Each include
   * brings its own lookups with it: github.com's record shows 8, but the
   * includes behind it add 2 more for a real total of 10 - exactly at the
   * limit. One more include and receivers return PermError, and the SPF is
   * simply void.
   */
  function spf(domain, resolver) {
    var state = { lookups: 0, errors: [], macros: [], seen: {}, tree: null };

    function walk(name, depth, via) {
      var node = { domain: name, via: via, record: null, lookups: 0, children: [] };
      if (depth > MAX_DEPTH) {
        state.errors.push({ code: 'too-deep', domain: name });
        return Promise.resolve(node);
      }
      var key = name.toLowerCase();
      if (state.seen[key]) {
        state.errors.push({ code: 'loop', domain: name });
        return Promise.resolve(node);
      }
      state.seen[key] = true;

      return resolver.txt(name).then(function (r) {
        if (r.status === 'error') {
          state.errors.push({ code: 'lookup-failed', domain: name });
          return node;
        }
        var recs = r.txt.filter(isSpf);
        if (recs.length === 0) {
          if (depth > 0) { state.errors.push({ code: 'include-has-no-spf', domain: name }); }
          return node;
        }
        if (recs.length > 1) {
          state.errors.push({ code: 'multiple-records', domain: name });
        }
        node.record = recs[0];
        var p = parseSpf(recs[0]);
        state.macros = state.macros.concat(p.macros);

        node.lookups = p.lookups.length;
        state.lookups += p.lookups.length;
        if (depth === 0) { node.all = p.all; node.hasPtr = p.hasPtr; }

        var next = [];
        p.includes.forEach(function (inc) {
          if (/%/.test(inc)) { return; }   /* macro: cannot be expanded without a sender */
          next.push(walk(inc, depth + 1, 'include'));
        });

        /* RFC 7208 section 6.1: redirect is ignored when the record has an
           "all" mechanism, so it is neither followed nor counted. */
        if (p.redirect && p.all === null) {
          state.lookups += 1;
          node.lookups += 1;
          if (!/%/.test(p.redirect)) { next.push(walk(p.redirect, depth + 1, 'redirect')); }
        }

        return Promise.all(next).then(function (kids) {
          node.children = kids;
          /* a redirect's "all" replaces this record's missing one */
          if (depth === 0 && node.all === null) {
            kids.forEach(function (k) {
              if (k.via === 'redirect' && k.record) { node.all = parseSpf(k.record).all; }
            });
          }
          return node;
        });
      });
    }

    return resolver.txt(domain).then(function (top) {
      if (top.status === 'error') {
        return { found: null, verdict: 'lookup-failed', lookups: 0, errors: [], tree: null };
      }
      var recs = top.txt.filter(isSpf);
      if (recs.length === 0) {
        return { found: false, verdict: 'missing', lookups: 0, errors: [], tree: null };
      }
      return walk(domain, 0, null).then(function (tree) {
        var all = tree.all == null ? null : tree.all;
        var r = {
          found: true,
          record: tree.record,
          multiple: recs.length > 1,
          all: all,
          lookups: state.lookups,
          topLevelLookups: tree.lookups,
          hasPtr: !!tree.hasPtr,
          macros: state.macros,
          errors: state.errors,
          tree: tree
        };
        r.verdict = spfVerdict(r);
        return r;
      });
    });
  }

  /**
   * One word for the SPF outcome. The PermErrors come first: when any of them
   * applies, receivers treat SPF as failed to evaluate, whatever "all" says.
   */
  function spfVerdict(r) {
    if (r.found === false) { return 'missing'; }
    if (r.multiple) { return 'permerror-multiple'; }
    if (r.lookups > SPF_LOOKUP_LIMIT) { return 'permerror-lookups'; }
    for (var i = 0; i < r.errors.length; i++) {
      if (r.errors[i].code === 'include-has-no-spf') { return 'permerror-include'; }
    }
    if (r.all === '+') { return 'open'; }        /* +all: anyone may send */
    if (r.all === '-') { return 'fail'; }
    if (r.all === '~') { return 'softfail'; }
    return 'neutral';                             /* ?all, or no all at all */
  }

  /* ---------------------------------------------------------------- DMARC */

  function isDmarc(rec) { return /^v=DMARC1\s*(;|$)/i.test(rec); }

  /**
   * Parse a DMARC record into its tags. Tag names are case-insensitive;
   * unknown tags are kept but ignored, as RFC 7489 requires.
   */
  function parseDmarc(rec) {
    var tags = {};
    String(rec).split(';').forEach(function (part) {
      var i = part.indexOf('=');
      if (i < 0) { return; }
      var k = part.slice(0, i).trim().toLowerCase();
      var v = part.slice(i + 1).trim();
      if (k && !Object.prototype.hasOwnProperty.call(tags, k)) { tags[k] = v; }
    });
    var p = (tags.p || '').toLowerCase();
    var sp = (tags.sp || '').toLowerCase();
    var pct = tags.pct === undefined ? 100 : Number(tags.pct);
    return {
      record: rec,
      p: p,
      sp: sp,
      pct: isNaN(pct) ? 100 : Math.max(0, Math.min(100, pct)),
      rua: tags.rua || '',
      ruf: tags.ruf || '',
      adkim: (tags.adkim || 'r').toLowerCase(),
      aspf: (tags.aspf || 'r').toLowerCase(),
      tags: tags
    };
  }

  var POLICIES = { none: true, quarantine: true, reject: true };

  /**
   * Find the DMARC record that governs a domain.
   *
   * A subdomain with no record of its own inherits the policy of the domain
   * above it - using sp= if set, otherwise p=. Checking only _dmarc.<domain>
   * reports every subdomain of a protected domain as unprotected. This walks
   * up the tree (the approach DMARCbis takes, which needs no public suffix
   * list), stopping before the top-level domain.
   */
  function dmarc(domain, resolver) {
    var labels = domain.toLowerCase().split('.');
    var candidates = [];
    for (var i = 0; i < labels.length - 1 && candidates.length < 8; i++) {
      candidates.push(labels.slice(i).join('.'));
    }

    function tryAt(idx) {
      if (idx >= candidates.length) {
        return Promise.resolve({ found: false, verdict: 'missing' });
      }
      var at = candidates[idx];
      return resolver.txt('_dmarc.' + at).then(function (r) {
        if (r.status === 'error') {
          return { found: null, verdict: 'lookup-failed', foundAt: at };
        }
        var recs = r.txt.filter(isDmarc);
        if (recs.length === 0) { return tryAt(idx + 1); }

        /* RFC 7489 section 6.6.3: more than one record and DMARC is not
           applied at all. Taking the first one, which is the obvious thing to
           do, reports a domain with no working policy as protected. */
        if (recs.length > 1) {
          return { found: true, multiple: true, foundAt: at, inherited: idx > 0,
                   records: recs, verdict: 'invalid-multiple' };
        }

        var d = parseDmarc(recs[0]);
        d.found = true;
        d.multiple = false;
        d.foundAt = at;
        d.inherited = idx > 0;

        var eff = d.p;
        if (d.inherited) { eff = d.sp || d.p; }
        if (!POLICIES[eff]) {
          /* RFC 7489 6.6.3: an invalid or missing p= with a valid rua is
             treated as p=none; without one the record is unusable. */
          eff = d.rua ? 'none' : '';
        }
        d.effectivePolicy = eff;
        d.subdomainPolicy = POLICIES[d.sp] ? d.sp : d.p;
        d.verdict = dmarcVerdict(d);
        return d;
      });
    }
    return tryAt(0);
  }

  function dmarcVerdict(d) {
    if (!d.found) { return 'missing'; }
    if (d.multiple) { return 'invalid-multiple'; }
    if (d.effectivePolicy === '') { return 'invalid'; }
    if (d.effectivePolicy === 'none') { return 'monitoring'; }
    if (d.effectivePolicy === 'quarantine') { return 'quarantine'; }
    if (d.pct < 100) { return 'reject-partial'; }
    return 'reject';
  }

  /* ----------------------------------------------------------------- DKIM */

  function dkim(domain, resolver, selectors) {
    var list = selectors || DKIM_SELECTORS;
    return Promise.all(list.map(function (sel) {
      return resolver.txt(sel + '._domainkey.' + domain).then(function (r) {
        if (r.status !== 'ok') { return null; }
        var hit = r.txt.some(function (t) {
          return /(^|;)\s*(v\s*=\s*DKIM1|k\s*=|p\s*=\s*[A-Za-z0-9+\/])/i.test(t);
        });
        return hit ? sel : null;
      });
    })).then(function (found) {
      return { found: found.filter(Boolean), probed: list.length };
    });
  }

  /* ---------------------------------------------------------------- whole */

  function cleanDomain(raw) {
    var s = String(raw == null ? '' : raw).trim().toLowerCase();
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
    s = s.replace(/^[^@/]*@/, '');   /* user@example.com -> example.com */
    s = s.split('/')[0].split('?')[0].split('#')[0];
    s = s.replace(/:\d+$/, '').replace(/\.$/, '');
    return s;
  }

  /**
   * Can this domain be spoofed? The headline verdict is driven by DMARC,
   * because DMARC is what tells a receiver to act; SPF and DKIM are what
   * DMARC checks.
   *
   * spoofable   no DMARC, or DMARC that is not applied (duplicates, invalid)
   * monitoring  p=none: reports are collected, mail is delivered anyway
   * partial     quarantine, or reject applied to only some mail
   * protected   reject at 100%
   */
  function check(raw, opts) {
    opts = opts || {};
    var domain = cleanDomain(raw);
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain)) {
      return Promise.reject(new Error('not a domain name: ' + JSON.stringify(raw)));
    }
    var resolver = opts.resolver || makeResolver(opts);

    return Promise.all([
      spf(domain, resolver),
      dmarc(domain, resolver),
      opts.dkim === false ? Promise.resolve(null) : dkim(domain, resolver, opts.selectors),
      resolver.mxCount(domain)
    ]).then(function (r) {
      var s = r[0], d = r[1], k = r[2], mx = r[3];
      var verdict;
      if (d.verdict === 'lookup-failed') { verdict = 'unknown'; }
      else if (d.verdict === 'missing' || d.verdict === 'invalid' || d.verdict === 'invalid-multiple') { verdict = 'spoofable'; }
      else if (d.verdict === 'monitoring') { verdict = 'monitoring'; }
      else if (d.verdict === 'reject') { verdict = 'protected'; }
      else { verdict = 'partial'; }

      var findings = [];
      if (d.verdict === 'invalid-multiple') { findings.push('dmarc-multiple-records'); }
      if (d.found && !d.inherited && d.effectivePolicy !== 'none' && d.subdomainPolicy === 'none') {
        findings.push('subdomains-unprotected');
      }
      if (d.inherited) { findings.push('dmarc-inherited-from-' + d.foundAt); }
      if (s.verdict === 'missing') { findings.push('spf-missing'); }
      if (/^permerror/.test(s.verdict)) { findings.push('spf-' + s.verdict); }
      if (s.verdict === 'open') { findings.push('spf-plus-all'); }
      if (s.hasPtr) { findings.push('spf-ptr-deprecated'); }
      if (s.found && s.lookups > 8 && s.lookups <= SPF_LOOKUP_LIMIT) { findings.push('spf-near-lookup-limit'); }

      return { domain: domain, verdict: verdict, findings: findings,
               spf: s, dmarc: d, dkim: k, mx: mx };
    });
  }

  return {
    check: check,
    spf: spf,
    dmarc: dmarc,
    dkim: dkim,
    parseSpf: parseSpf,
    parseDmarc: parseDmarc,
    spfVerdict: spfVerdict,
    txtData: txtData,
    makeResolver: makeResolver,
    cleanDomain: cleanDomain,
    SPF_LOOKUP_LIMIT: SPF_LOOKUP_LIMIT,
    DKIM_SELECTORS: DKIM_SELECTORS
  };
});
