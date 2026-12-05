# Check `active_ssti` — server-side template injection, proven with arithmetic only

- **Code:** `apps/scanner/internal/activescan/ssti.go` · tests: `ssti_test.go`, `internal/active/payloads_test.go` (`TestSstiPayloadsArithmeticOnly`)
- **i18n:** `checks.json` → `active_ssti` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0039); active (ADR-0008)
- **Finding key:** `template_injection (critical)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A query parameter that is compiled into a server-side template, so template syntax in the value
is evaluated by the engine (Jinja2/Twig/Nunjucks, Freemarker/Mako/EL, ERB/EJS, Ruby/Pug styles).

## How it works

Each payload wraps plain arithmetic in one engine family's delimiters around a marker:
`gh7s{{7*191}}x`, `gh7s${7*191}x`, `gh7s<%=7*191%>x`, `gh7s#{7*191}x`. Only an engine that
evaluates it returns `gh7s1337x`; the number is never sent, so a reflection cannot match, and a
browser-side template (evaluated after the response, e.g. AngularJS) is never seen. A finding
needs: no marker on the unmodified page; `gh7s1337x` for the payload; and `gh7s1351x` (7×193),
not `gh7s1337x`, for the control — the engine computes what is sent. A plain `{{7*7}}` → `49`
is not used: `49` occurs in ordinary pages. `TestSstiPayloadsArithmeticOnly` rejects any payload
that is not this arithmetic. Nothing is read, written, fetched or slowed.

## Not reported (false-positive discipline)

- a reflection of the payload, client-side template evaluation, a canned or cached marker;
- blind SSTI (no rendered output) — proving it would require real code execution on the target,
  which do-no-harm rules out; error-only signals; POST-only parameters (ADR-0008 §4).

## Safety (every active check, ADR-0008)

Off everywhere until the founder's checkpoint (`SCANNER_ACTIVE_ENABLED`, `ACTIVE_TESTING_APPROVED`;
migration 0039 registers the module disabled); exactly the verified origin with ownership re-proven
per scan and a recorded consent; kill switch, 1 request/s, per-scan and per-module budgets, circuit
breaker, GET only, append-only request log; payloads only from the reviewed catalogue.

## Validation (Gate M)

`test_corpus/active/run.sh` on the purpose-built `av-ssti` site (two concatenated parameters,
Jinja-style and Freemarker-style, next to a fixed-template and an encoded-echo look-alike) and
every other lab target as a false-positive control; confirmed by OWASP ZAP 2.17.0's Server Side
Template Injection rule (90035). Scorecards: `docs/accuracy-active/`.

## Which points are probed

Only points whose current value already appears in the baseline page (the computed marker has to reach the page) and whose baseline does not redirect. The check runs after the proven active checks, so it never spends their share of the scan's request budget.
