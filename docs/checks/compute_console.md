# Check `compute_console` — compute consoles reachable from the internet

- **Code:** `apps/scanner/internal/checks/compute_console.go` · tests: `compute_console_test.go`
- **i18n:** `checks.json` → `compute_console` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** its own module, ships disabled (migration 0040) until its scorecard meets the gate
- **Finding keys:** `jupyter_open (critical)`, `jupyter_login_exposed (medium)`
- **Products:** Jupyter (Jupyter Server 2.x: JupyterLab, Notebook 7). Kept apart from `open_admin`'s
  Werkzeug debugger on purpose: a compute console is a product whose *purpose* is running code, and
  its remediation is product-specific (tokens, binding, JupyterHub), not a framework debug switch.

## What it detects

- `jupyter_open`: the Jupyter API answers without a token or password, so anyone can start a kernel
  and run code on the server.
- `jupyter_login_exposed`: a token- or password-protected Jupyter server whose login page answers
  from the internet.

## How it works (GET only, nothing is started)

- `GET /api/kernelspecs`. In jupyter_server this endpoint is **authenticated by default** (403 JSON
  without a token). A `200` JSON document that parses into Jupyter's kernelspec model — a `default`
  kernel name that is one of the `kernelspecs`, each with a `spec` — therefore proves authentication
  is off. Parsed, not substring-matched; served as JSON.
- `GET /login`, only when the API is not open: `200` HTML with a password field `id="password_input"`
  and the Jupyter page shell (`id="jupyter-main-app"` or the `jupyter_server` brand).
- As every passive signature check: the soft-404 baseline is compared first, and 401/403 never count.

## Not reported (false-positive discipline)

A 403 from the API (the default, protected setup) is not `jupyter_open`; JSON that merely contains
the words; HTML served under a JSON path; a generic login page with a password field; Jupyter served
under a non-root base URL (out of scope: only the origin root is probed).

## Validation (Gate L)

Two heavy lab targets from the pinned `quay.io/jupyter/base-notebook` image: `jupyter-open` (all
authentication disabled) `jupyter-token` (default random token) and `jupyter-pw` (password set, token off); every other web lab target is a
false-positive control. The truth is the pinned product's own behaviour, as for `open_admin`.
