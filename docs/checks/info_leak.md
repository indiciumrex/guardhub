# Check `info_leak` — information leaks

- **Code:** `apps/scanner/internal/checks/info_leak.go` · tests: `info_leak_test.go`, `info_leak_more_test.go` (real captured pages in `testdata/info_leak/`)
- **Category:** disclosure · **i18n:** `checks.json` → `info_leak`

## What it detects and how

| Finding key | Severity | Params | Source | Signature |
|---|---|---|---|---|
| `server_version_disclosed` | low | `header`, `value` | `GET /` | `Server` matches `name/1.2…` (e.g. `Apache/2.4.41 (Ubuntu)`, `nginx/1.18.0`) or contains a dotted version anywhere (`Jetty(9.4.51.v20230217)`, ZAP rule 10036's test); `cloudflare`, `Kestrel` or `nginx` without a version are not reported |
| `framework_version_disclosed` | low | `header`, `value` | `GET /` | `X-Powered-By`, `X-AspNet-Version` or `X-AspNetMvc-Version` contains a digit (`PHP/7.4.3`, `PHP 8`, `4.0.30319`; plain `Express`, `ASP.NET` or `Next.js` is not reported). One finding per header |
| `internal_ip_disclosed` | low | `header`, `value` | `GET /` and the 404 probe | An RFC 1918 address (10/8, 172.16/12, 192.168/16, dotted or as an AWS `ip-10-0-1-5` name) in a header that carries server-side addresses: `Location`, `Content-Location`, `Refresh`, `Via`, `X-Backend-Server`, `X-Server-IP`, `X-Upstream`, `X-Real-Server`, `X-Served-By`. Not the scanned host's own address. One finding per header |
| `stack_trace_exposed` | medium | `path` | 404 probe, then `/` | Python `Traceback (most recent call last):`; Java `at pkg.Class.method(File.java:NN)`; .NET `Server Error in '…' Application` or `at … in …:line NN`; PHP `Fatal error/Parse error/Warning/Notice/Uncaught … on line NN`; Node `at … (/path/file.js:NN:NN)`; Ruby `file.rb:NN:in`; Go `goroutine N [state]:` + a frame's call line + its tab-indented `file.go:NN` (panic output, `runtime/debug.Stack`) |
| `debug_mode_enabled` | high | `framework` | 404 probe, then `/` | Django: `DEBUG = True` + `django`; Laravel: `laravel` + (`ignition` or `window.ignite`); Rails: `Action Controller: Exception caught` or `Rails.root:`; Flask: `Werkzeug Debugger` or `__debugger__`; ASP.NET Core Developer Exception Page: `An unhandled exception occurred while processing the request.` + `id="stackpage"`; Symfony ErrorHandler (`APP_DEBUG=1`, also on a plain 404): `Symfony Exception` + `exception-message-wrapper` |
| `directory_listing_enabled` | medium | `path` | see below | `<title>Index of /`, `<h1>Index of /`, `Directory listing for /` (Python), `[To Parent Directory]` (IIS); status 200 |

- When a page shows a debug page, the stack-trace finding for that same page is skipped (one root cause, one finding). Only the first page with a trace is reported.
- Only the **first** directory listing is reported, because the fix is server-wide.

## Deliberately not checked

- **Private addresses in page bodies** (ZAP rule 2 reads them): tutorials, router manuals and status pages print addresses such as 192.168.1.1 as text. Only headers that carry server-side addresses are read, and never request echoes (`X-Forwarded-For`, `X-Real-IP`), which show the scanner's own address.
- **Generic error phrases** (ZAP rules 90022/10023: "Internal Server Error", "PHP Warning" anywhere in a page): a phrase is not a trace. Only structural formats (file:line frames, framework page markup) count.
- **Spring Boot's Whitelabel Error Page**: it names the framework but shows no code; Java stack traces in it (`server.error.include-stacktrace`) are found by the Java signature.

## Requests sent (all `GET`)

`/` (cached, shared with preflight and `security_headers`), the fixed 404 probe `/guardhub-scanner-404-probe-7f3a9c1e` (cached, shared), then `/uploads/`, `/images/`, `/assets/`, `/static/`, `/backup/` until a listing is found. That is at most 7 requests, usually 5 new ones.

## Evidence

Headers: kind `http_header`, location `<url>#header=<Name>` (a stable fingerprint per header), payload `Name: value`. Pages: kind `http_response`, payload with status, title and signature name. For stack traces it also includes the matched line, at most 200 characters, with URL credentials masked.

## Plain-language text (en)

For example, `debug_mode_enabled`: "{framework} is running in debug mode". Debug pages show code, settings and sometimes secrets to anyone who triggers an error. Fix: turn off debug in production (Django `DEBUG = False`, Laravel `APP_DEBUG=false`, Rails production environment), redeploy, rotate any secrets that were shown.

## False-positive risk: low

- Every signature is a structural pattern (file:line formats, framework page markup), not a keyword: a blog post that mentions "Python traceback" or "Index of" in prose does not match (tested).
- Version headers are reported only when a version number is present.
- SPA soft-404 pages are handled (tested).

## Ground truth

`test_corpus/oracles/infoleak/oracle_infoleak.py` (CI header-truth, every lab target): the same pages read with Python's standard library (html.parser, ipaddress) and each framework's own error-template markup, plus OWASP ZAP 2.17.0's passive rules on the same URLs through one pinned ZAP daemon. ZAP's 10036 (Server version), 10037 (X-Powered-By with a digit), 10061 (X-AspNet-Version) and 10033 (directory browsing) alerts must all be in the truth. Lab targets (`nginx/il.conf`, real captured error pages in `site/il/`): `il-aspnetcore`, `il-symfony`, `il-gopanic`, `il-internalip`, `il-poweredby` (positives); `il-symfonyprod`, `il-publicip` (negatives).

## Why it is do-no-harm

GETs of the home page, one path that does not exist, and a few common folder URLs. We never trigger errors with crafted input; we only look at how the site answers a normal "not found".
