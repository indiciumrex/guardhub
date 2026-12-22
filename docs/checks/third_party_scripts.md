# Check `third_party_scripts` — scripts and embeds from abandoned domains

- **Code:** `apps/scanner/internal/checks/third_party_scripts.go`, `internal/rdap` · tests beside both
- **i18n:** `checks.json` → `third_party_scripts` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0065, starter plan); passive, verified sites only (not on the observe-only list)

## What it detects

| Finding key | Severity | When |
|---|---|---|
| `script_domain_unregistered` | critical | the home page loads a script whose domain does not exist in DNS **and** the registry says it is not registered |
| `script_domain_lapsing` | high | it does not exist in DNS **and** the registry lists it as `redemption period` or `pending delete` |
| `resource_domain_unregistered` | high | the same as `script_domain_unregistered`, for a stylesheet (`<link rel=stylesheet>`) or a frame (`<iframe>`) |
| `resource_domain_lapsing` | medium | the same as `script_domain_lapsing`, for a stylesheet or a frame |

A stylesheet or a frame cannot run script in the page, hence the lower severity: whoever owns its domain can hide or
rewrite what visitors see, read parts of the page through CSS selectors, or show a fake login or payment form inside
it. Params: `domain`, `resource` (its address), `kind` (`stylesheet` or `iframe`).

One finding per domain. When the script's host is an alias (CNAME), the domain at the end of the chain is judged.

## How it works

1. The home page (shared with the other checks) is parsed as HTML for `<script src>`, then `<link rel=stylesheet>` and
   `<iframe src>`, on other domains. A domain that also serves one of the page's scripts is reported once, as a script.
2. Public DNS is asked for each host, at most 10 per scan, script hosts first. Only a clear "does not exist" goes on; the domain
   itself is then asked for twice.
3. Only then the public registry of the domain's ending is asked, one GET per domain (RDAP, see
   `domain_registration.md`).

**The script's server is never contacted**, and neither is any other host a page names.

## Not reported (false-positive discipline)

- a host that resolves, a lookup that fails, a removed name below a domain that still exists;
- a domain that is registered but has no DNS at the moment (hold, unpaid DNS provider);
- a script or stylesheet with an `integrity` attribute: another file would be refused;
- `<link rel=preload>`, `<link rel=modulepreload>` and import-map entries: they fetch or name a script but do not run
  it, so the page alone does not prove the code runs (considered and left out for 0 false positives);
- links, images, icons and media: they cannot change the page's code or layout in a harmful way;
- scripts in comments, `<noscript>` or `<template>`, with a non-JavaScript `type`, and `http://` scripts on an
  `https://` page (browsers block them; `content_signals` reports them);
- the site's own domain, IP addresses, names handed out below a company's domain (`someone.github.io`), and endings
  without a listed registry server (`.io`, `.de`, `.tr`, ...).

A registry that does not answer is an error of the check, not a clean result.

## Ownership

`content_signals` (`sri_missing`) lists scripts without `integrity` from domains that work; it may name the same
script, but the problem and the fix differ. `subdomain_takeover` covers names under the site's own host.

## Outside the declared scope

- scripts added by other scripts, pages other than the home page;
- a Content-Security-Policy that already blocks the domain: the finding still appears, because the policy would be the
  only thing left in the way.

## Privacy

The registry learns that somebody looked up the script's domain (ADR-0005, addendum). The privacy text must name this
lookup before the module is switched on.

## Validation (Gate L)

Fourteen `tp-*` lab targets: seven positive (eight findings: `tp-css` a stylesheet from an unregistered domain,
`tp-frame` a frame from a domain in pending delete), seven negative (`tp-preload`: a preload, a modulepreload and an
import map naming scripts on an unregistered domain). Names that do not exist are answered by the
lab's resolver, registry entries by `test_corpus/dr/rdap.py`. Independent oracle (CI header-truth):
`test_corpus/oracles/registry`, where html5lib reads the page (scripts, stylesheets, frames), BIND's dig asks the resolver and whoisit reads the
registry; `compare.py` fails unless its keys equal the manifests'. Scorecard: `docs/accuracy/third_party_scripts.md`.
