# Check `form_security` — where forms send what visitors type

- **Code:** `apps/scanner/internal/checks/form_security.go` · tests: `form_security_test.go`
- **i18n:** `checks.json` → `form_security` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0060, starter plan); passive, verified sites only (not on the observe-only list)

## What it detects

| Finding key | Severity | When |
|---|---|---|
| `password_sent_unencrypted` | high | a form with a password field submits to an `http://` address |
| `password_in_url` | medium | such a form uses GET, so the password becomes part of the address |
| `form_action_insecure` | medium | another form on an HTTPS page submits to an `http://` address |

One finding per key and site: the fix is the same for every form.

## How it works (GET only)

It reads the home page (the request every check shares) and the login page the home page links to on the same
origin: at most one request of its own. No form is filled in or submitted.

The address comes from the form's `action` and the page's `<base href>`; without an action it is the page itself.

## Not reported (false-positive discipline)

- what the browser stops or upgrades: `upgrade-insecure-requests`, a CSP `form-action` that refuses the
  address, HSTS of the page's own host;
- a form without a method on a page with scripts: browsers would use GET, but scripts usually submit such forms;
- fields without a name and disabled ones (never submitted); `localhost`; `javascript:` and `mailto:` actions;
- forms in `<template>`, `<noscript>`, comments and text.

## Outside the declared scope

- forms that a script adds, and requests that scripts send; `formaction` on buttons; fields tied to a form by `form="..."`;
- missing CSRF tokens: the page alone cannot prove that a form is unprotected;
- other pages. A plain HTTP page without a password field is `tls_cert`'s finding.

## Validation (Gate L)

The `fs-*` lab targets (`test_corpus/nginx/fs.conf`, pages in `test_corpus/fs/`), and the real login pages of the
third-party lab apps that serve plain HTTP. Independent oracle (CI header-truth): `test_corpus/oracles/forms` types
a marker into each form and submits it in Chromium, reads the address the browser asks for, and aborts every
request; `compare.py` fails unless its keys equal the manifests'. Scorecard: `docs/accuracy/form_security.md`.
