# Check `active_path_traversal` — path traversal / local file inclusion, proven read-only

- **Code:** `apps/scanner/internal/activescan/traversal.go` · tests: `traversal_test.go`, `traversal_deep_test.go`
- **i18n:** `checks.json` → `active_path_traversal` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0037); active (ADR-0008)
- **Finding key:** `path_traversal (high)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A query parameter that reaches a file path, so parent-directory escapes read a file outside the
intended folder (path traversal / local file inclusion).

## How it works

For each discovered injection point the payloads are tried in order, and the first that proves the
flaw ends the point:

| Payload | Value | Control | Reaches |
|---|---|---|---|
| `traversal.rel` | `../../../../../../../../etc/passwd` | `etc/passwd` | an unsanitised join |
| `traversal.abs` | `/etc/passwd` | `passwd` | a parameter read as a whole path |
| `traversal.strip` | `....//` ×8 `etc/passwd` | `etc/passwd` | a filter that deletes `../` once (`....//` leaves `../`) |
| `traversal.dblenc` | `%2e%2e%2f` ×8 `etc%2fpasswd` (sent percent-encoded once more) | `etc%2fpasswd` | an app that refuses `..` and then decodes again |
| `traversal.win.rel` | `..\` ×8 `windows\win.ini` | `windows\win.ini` | a Windows join |
| `traversal.win.abs` | `C:\Windows\win.ini` | `win.ini` | a parameter read as a whole Windows path |

The last four (`strip`, `dblenc`, `win.rel`, `win.abs`) go only to a value that names a file: not a whole URL, and its
last `/` or `\` segment ends in an extension (`report.txt`, `C:\inetpub\files\report.txt`). A whole URL (`https://…` or
`//…`) or a route (`/home`), a redirect or fetch target, gets the first two only, as before this deepening, so those
points cost 3 requests and not 7.

Each payload's own file signature must be absent from the unmodified page, present in the
payload's answer, and **absent** for the harmless control of the same shape with no escape. The
signatures are deliberately strict: for passwd, `root:` with UID and GID both `0`; for win.ini, all
three section headers `[fonts]`, `[extensions]` and `[mci extensions]`, each alone on its line.
Neither shape occurs in ordinary page content, so a match is a disclosed system file. The probes
only read a world-readable file; nothing is written, changed or slowed.

The payload review (`payloads_test.go`, `TestTraversalFileReview`) admits only two files for this
module, however a value is escaped, encoded or separated: `etc/passwd` and `windows/win.ini`.
`/etc/shadow`, `web.config`, `.env`, `boot.ini`, SAM, `/proc` and any UNC or other host are rejected.
`boot.ini` is left out on purpose: it exists only on Windows XP and Server 2003, which also have
`win.ini`, so it would find nothing more.

## Not reported (false-positive discipline)

- a page that already shows the signature without any payload (not traversal-controlled);
- an endpoint that returns the file for the no-escape control too (it is not the `../` that
  reaches it);
- an endpoint that answers any unknown name with a sample file (the control gets it too);
- application files, null-byte tricks and encodings beyond the six reviewed payloads (the check
  declares the passwd and win.ini signatures only; other disclosures are out of its scope).

## Safety (every active check, ADR-0008)

- **Off everywhere** until the founder's checkpoint (ADR-0008 §8): the scanner refuses
  `active_scan` jobs unless `SCANNER_ACTIVE_ENABLED=true`, and the admin refuses to switch an
  active module on unless `ACTIVE_TESTING_APPROVED` is set (migration 0037 registers it disabled).
- **Scope:** exactly the verified origin, ownership proven again at the start of every scan and a
  recorded consent (`active_consents`); excluded paths honoured.
- **Fences** (`internal/active`): kill switch (fail-closed), 1 request/s, 300 requests per scan and
  100 per module, circuit breaker, GET only, at most 3 same-origin redirects, every request in the
  append-only `active_request_log`.
- **Payloads** come only from the reviewed catalogue (`internal/active/payloads.go`); its test
  rejects data-changing SQL, delays, self-executing markup, internal addresses, non-http schemes
  and long values. The traversal payloads read a world-readable file and name no host.
- **Discovery** (`internal/activescan/discover.go`) supplies the injection points (links, GET forms
  and endpoints named in JavaScript); state-changing links and forms are never requested.

## Validation (Gate M)

`test_corpus/active/run.sh`: `scanner activelab` (the production path) on the purpose-built
`av-lfi` site (two unsanitised endpoints next to a `basename()` and an allow-list look-alike), the
`av-lfi2` site (a Windows join, a whole Windows path, a strip-once filter and a second decode, next
to a Windows basename, a strip-until-clean filter, a decode-then-refuse check and a page that
answers any unknown name with a sample win.ini),
DVWA's `fi` local-file-inclusion endpoint, and every other lab target as a false-positive control;
ground truth in `test_corpus/active/manifests`, confirmed by OWASP ZAP 2.17.0 (Path Traversal
scan rule 6, pinned by digest, `test_corpus/oracles/zap`). Scorecards: `docs/accuracy-active/`.

## Which points are probed

Only points whose current value already names a file or path (a `/` or `\` separator, or a file extension). The check runs after the proven active checks, so it never spends their share of the scan's request budget.
