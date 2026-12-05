# Check `active_path_traversal` — path traversal / local file inclusion, proven read-only

- **Code:** `apps/scanner/internal/activescan/traversal.go` · tests: `traversal_test.go`
- **i18n:** `checks.json` → `active_path_traversal` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0037); active (ADR-0008)
- **Finding key:** `path_traversal (high)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A query parameter that reaches a file path, so parent-directory escapes read a file outside the
intended folder (path traversal / local file inclusion).

## How it works

For each discovered injection point: the unmodified page must not already contain the signature;
a traversal payload (`traversal.rel` = `../../../../../../../../etc/passwd`, then `traversal.abs`
= `/etc/passwd`) must make the response contain the first line of a Unix passwd file
(`root:…:0:0:`); and a harmless control of the same shape with no escape (`etc/passwd`, `passwd`)
must **not** return it. The signature is deliberately strict — `root:` with UID and GID both `0` —
because that exact shape does not occur in ordinary page content, so a match is a disclosed
system file. The probe only reads a world-readable file; nothing is written, changed or slowed.

## Not reported (false-positive discipline)

- a page that already shows the signature without any payload (not traversal-controlled);
- an endpoint that returns the file for the no-escape control too (it is not the `../` that
  reaches it);
- Windows or application files, encodings and null-byte tricks beyond the two reviewed payloads
  (the check declares the Unix passwd signature only; other disclosures are out of its scope).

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
`av-lfi` site (two unsanitised endpoints next to a `basename()` and an allow-list look-alike),
DVWA's `fi` local-file-inclusion endpoint, and every other lab target as a false-positive control;
ground truth in `test_corpus/active/manifests`, confirmed by OWASP ZAP 2.17.0 (Path Traversal
scan rule 6, pinned by digest, `test_corpus/oracles/zap`). Scorecards: `docs/accuracy-active/`.

## Which points are probed

Only points whose current value already names a file or path (a `/` or `\` separator, or a file extension). The check runs after the proven active checks, so it never spends their share of the scan's request budget.
