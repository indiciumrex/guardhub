# Check `domain_registration` — expiry and transfer lock of the site's own domain

- **Code:** `apps/scanner/internal/checks/domain_registration.go`, `internal/rdap` · tests beside both
- **i18n:** `checks.json` → `domain_registration` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0064, starter plan); passive, verified sites only (not on the observe-only list)

## What it detects

| Finding key | Severity | When |
|---|---|---|
| `domain_expired` | high | the registry's expiration date is more than a day ago |
| `domain_expiring_soon` | medium | it is at most 14 days away |
| `domain_transfer_lock_missing` | low | the status list has neither `client transfer prohibited` nor `server transfer prohibited` |

## How it works

One GET to the public registry of the domain's ending (RDAP, RFC 9082/9083); no request to the site. Only the domain
name is sent. The servers come from IANA's list, embedded as `internal/rdap/servers.json` (1,203 endings, published
2026-12-02), so a scanned page can never choose the address. Redirects are not followed and certificates are verified.
For `www.shop.example.co.uk` the registered domain is `example.co.uk` (Public Suffix List).

To refresh the list, take `https://data.iana.org/rdap/dns.json`, keep the https servers and ship it as a release.

## Not reported (false-positive discipline)

- **a missing lock on country endings:** many of their registries protect transfers in another way and show no lock
  (`.fr` answers `active` for well-protected domains). Only generic endings whose registry follows ICANN's response
  profile are judged;
- the reseller's own date (`registrar expiration`); a date in the last 24 hours counts as "soon", because a renewal
  may be running;
- names a company hands out below its own domain (`someone.github.io`): nobody registered those;
- an ending without a listed server (`.io`, `.de`, `.tr`, ...), an answer without a date, a domain the registry does
  not know.

A registry that is down, limits us or answers something else is an error of the check, not a clean result.

## Outside the declared scope

- generic registries extend an expired domain by a year on the day itself and undo it if the provider does not pay.
  During that time the public date looks fine, so an unpaid domain is reported before the date, not after;
- who owns the domain, and the provider's account security: not public.

## Ownership

No other check reads the registry. `dns_email` and `dns_depth` judge the domain's DNS records.

## Privacy

The registry learns that somebody looked the domain up (ADR-0005, addendum). The privacy text must name this lookup
before the module is switched on.

## Validation (Gate L)

Ten `dr-*` lab targets: five positive (six findings), five negative. Their registry entries come from
`test_corpus/dr/rdap.py`, in the shape of Verisign's answers and with dates relative to now. Independent oracle (CI
header-truth): `test_corpus/oracles/registry`, where whoisit, a separate RDAP client, reads the entries; `compare.py`
fails unless its keys equal the manifests'. Scorecard: `docs/accuracy/domain_registration.md`.
