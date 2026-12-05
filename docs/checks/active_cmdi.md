# Check `active_cmdi` — OS command injection, proven with echo only

- **Code:** `apps/scanner/internal/activescan/cmdi.go` · tests: `cmdi_test.go`, `internal/active/payloads_test.go` (`TestCmdiPayloadsEchoOnly`)
- **i18n:** `checks.json` → `active_cmdi` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0038); active (ADR-0008)
- **Finding key:** `command_injection (critical)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A query parameter that reaches an operating-system shell, so shell syntax in the value is executed.

## How it works

Feedback-based only — ADR-0008 §5 forbids delays, so there is no time-based probe. Each payload
asks the shell to `echo` a marker with an arithmetic expression, `gh7c$((7*191))x`, after a pipe,
a command substitution `$(...)` (which also expands inside double quotes), a background `&`, a
newline, or backticks. Only a shell that evaluates the input turns it into `gh7c1337x`: the number
`1337` is never sent, so a page that merely reflects the payload cannot match. A finding needs:

1. the unmodified page does not contain either marker;
2. the payload's answer contains `gh7c1337x` (7×191 evaluated);
3. the control — the same payload with 7×193 — answers with `gh7c1351x` and not `gh7c1337x`, so
   the server computes what is sent rather than showing a fixed or cached string.

The only command any payload runs is `echo`; `TestCmdiPayloadsEchoOnly` rejects any other shape.
Nothing is read, written, fetched or slowed.

## Not reported (false-positive discipline)

- a reflection of the payload (it shows `$((7*191))`, never `1337`);
- a page that shows the marker without our input, or shows the same marker for both multipliers;
- injection that only a delay or an out-of-band callback would reveal (blind command injection),
  and POST-only parameters (ADR-0008 §4): outside the check's declared scope.

## Safety (every active check, ADR-0008)

Off everywhere until the founder's checkpoint (`SCANNER_ACTIVE_ENABLED`, `ACTIVE_TESTING_APPROVED`;
migration 0038 registers the module disabled); exactly the verified origin with ownership re-proven
per scan and a recorded consent; kill switch, 1 request/s, per-scan and per-module budgets, circuit
breaker, GET only, append-only request log; payloads only from the reviewed catalogue.

## Validation (Gate M)

`test_corpus/active/run.sh` on the purpose-built `av-cmdi` site (two parameters reaching the lab
container's real `/bin/sh`, unquoted and inside double quotes, next to an argument-list, an
allow-list and an encoded-echo look-alike) and every other lab target as a false-positive control;
confirmed by OWASP ZAP 2.17.0's Remote OS Command Injection rule (90020). Scorecards:
`docs/accuracy-active/`.

## Which points are probed

Only points whose current value already appears in the baseline page (the command's output has to reach the page) and whose baseline does not redirect. The check runs after the proven active checks, so it never spends their share of the scan's request budget.
