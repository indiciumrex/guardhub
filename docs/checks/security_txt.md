# Check `security_txt` — the security contact file (RFC 9116)

- **Code:** `apps/scanner/internal/checks/security_txt.go` · tests: `security_txt_test.go`
- **i18n:** `checks.json` → `security_txt` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0055, starter plan); passive, needs a verified site like every check that is not observe-only
- **Standard:** [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)

## What it detects

| Finding key | Severity | When |
|---|---|---|
| `security_txt_missing` | info | neither `/.well-known/security.txt` nor `/security.txt` serves the file |
| `security_txt_legacy_location` | info | only `/security.txt` serves it (§3 requires `/.well-known/`) |
| `security_txt_contact_missing` | low | no `Contact` field with a value (§2.5.3) |
| `security_txt_expires_invalid` | info | no `Expires`, more than one, or not an RFC 3339 date and time (§2.5.5) |
| `security_txt_expired` | low | the one `Expires` date has passed (§2.5.5) |

`info` takes nothing off the score: a missing file is a good practice not followed, not a vulnerability.

## How it works (GET only)

1. `GET /.well-known/security.txt`, following same-host redirects.
2. Only when the file is not there: `GET /security.txt`.
3. When a file was found: the shared request for an address that cannot exist, to recognise a catch-all.

At most 3 requests. Field names are case-insensitive, comments are skipped, and of an OpenPGP
cleartext-signed file only the signed text is read.

## Not reported (false-positive discipline)

- **"Missing" needs proof:** a 404 or 410, or a 200 that is not a security.txt (HTML, no RFC 9116 field,
  the same answer as an unknown address). 401, 403, 429, 5xx, a redirect to another host or no answer
  say nothing about the file, so nothing is reported.
- an old date in a comment or inside the signature block;
- unknown or misspelt fields as such (a misspelt `Contact` is reported as no contact).

## Outside the declared scope

Verifying the signature, `Canonical` matching, the language list, whether the contact works (nobody is
contacted), `http://` links, an `Expires` more than a year away, and files on another host.

## Validation (Gate L)

The `sx-*` lab targets (`test_corpus/nginx/sx.conf`, `test_corpus/sx/`), plus every other lab target: the
sites using `common.inc` serve a valid file (negatives), the rest serve none. Independent oracle (CI
header-truth): `test_corpus/oracles/securitytxt/oracle_securitytxt.py` judges the content with
[sectxt](https://github.com/DigitalTrustCenter/sectxt), the RFC 9116 parser Internet.nl uses; `compare.py`
fails unless its keys equal the manifests'. Scorecard: `docs/accuracy/security_txt.md`.
