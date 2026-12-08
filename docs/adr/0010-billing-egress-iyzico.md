# ADR-0010 — Billing egress: one narrow, isolated exception for the payment provider

- **Status:** accepted. Sandbox host only. Adding the live host is a separate, later change.
- **Date:** 2026-12-08
- **Context owner:** billing (iyzico client, `apps/api/guardhub_api/billing/iyzico.py`)
- **Touches:** ADR-0006 (the API has no internet; CONNECT-only egress proxy), ADR-0009 (CD gates),
  `docs/customer/billing.md`

## Context

`api` and `api-worker` have no internet: they sit only on internal networks (gate E-no-internet).
Each way out is an explicit, gated exception:

| Exception | Who | Where to | Gate |
|---|---|---|---|
| `github-egress` (ADR-0006) | api, api-jobs | `api.github.com`, `github.com` :443 | E-egress |
| OOB collaborator | scanner only | the OOB host | E-oob |
| `sentry-relay` | api, api-worker | the Sentry DSN host | H |
| **`billing-egress` (this ADR)** | **api only** | **`sandbox-api.iyzipay.com` :443** | **E-billing** |

The iyzico client (IYZWSv2 auth, TLS 1.2 floor) must reach iyzico's API. Without a way out it
cannot work inside the API container, and giving `api` a general egress network would break the
no-internet rule for everything else it does.

## Decision

1. **A dedicated proxy, `billing-egress`.** It runs the same CONNECT-only code as `github-egress`
   (`scanner egress-proxy`, `apps/scanner/internal/egressproxy`), in its own container:
   - CONNECT only, port 443 only, exact host allowlist; every other request gets `403`;
   - it refuses names that resolve to private or special addresses (probe IP guard);
   - it tunnels TLS end to end, so it sees the host name only, never keys, signatures or bodies.
   It is read-only, has no capabilities and logs only `egress refused` / `egress dial failed`
   with the host name.
2. **The allowlist is host-based and minimal: `sandbox-api.iyzipay.com` only.** It is fixed in
   `docker-compose.yml`, not in `.env`, so changing it is a reviewed code change. Default deny-all
   holds for every other host and port.
3. **Isolated from the scanner's network path.** `billing-egress` is on exactly two networks,
   both per colour:
   - `billing` (internal): `api` and `billing-egress` only;
   - `billing-out`: `billing-egress` only, its own way out.
   It is not on `backend` or `egress`, so the scanner, api-worker, api-jobs, web, github-egress
   and the data layer share no network with it. The scanner's networks are unchanged
   (`backend`, `egress`), and so are its own rules.
4. **TLS 1.2+.** The iyzico client sets a TLS 1.2 minimum with certificate and host
   verification on (`iyzico.tls_context`), and refuses any base URL that is not https on an
   iyzico API host. The proxy cannot downgrade it, because it only relays bytes.
5. **Secrets stay in `/opt/guardhub/shared/.env`** (`IYZICO_API_KEY`, `IYZICO_SECRET_KEY`;
   mode 600, gate C). They reach `api` only, never the proxy, and are never logged.
6. **Webhooks are not egress.** iyzico → GuardHub callbacks are inbound, through nginx and web
   like any other request. They have nothing to do with this allowlist and must never be added
   to it.
7. **CD gate E-billing, on every deploy** (`ops/deploy/cd.sh` `g_billing_egress`):
   - *Security, blocking:*
     - the proxy's allowlist is exactly `sandbox-api.iyzipay.com`;
     - its networks are exactly the colour's `billing` and `billing-out`;
     - `billing` holds only api and billing-egress, and `billing-out` only billing-egress;
     - from api, `CONNECT api.iyzipay.com:443`, `example.com:443` and
       `sandbox-api.iyzipay.com:80` are all refused.
   - *Reachability, never blocking:* `CONNECT sandbox-api.iyzipay.com:443` gets `200`. If iyzico
     is down, the gate is `ok-with-warning`. Billing is not live, so a provider outage must not
     block a deploy.

## Going live (a separate, later step: not part of this change)

Adding `api.iyzipay.com` needs its own PR that changes all three of these together:
- `EGRESS_PROXY_ALLOW` in `docker-compose.yml`;
- `want` in gate E-billing (which also stops refusing it);
- this ADR's table.
It goes through normal CI and gates A–K, and only after the founder approves going live. Until
then the gate fails any deploy whose allowlist differs from the sandbox host.

## Consequences

- One more small container per colour (0.25 CPU, 64 MB in production).
- `BILLING_EGRESS_PROXY` defaults to `http://billing-egress:8888`. The older Stripe checkout path
  uses the same setting, so Stripe calls go to this proxy too. They are refused (`api.stripe.com`
  is not allowed), which is correct while charging is off.
- The air-gap exception is explicit and auditable in three places that must agree: the compose
  file, this ADR and the CD gate.

## Alternatives considered

- **Put `api.iyzipay.com` hosts on `github-egress`:** rejected. That would mix two purposes in
  one allowlist, and `github-egress` sits on `backend`, which the scanner also joins.
- **Give `api` the `egress` network:** rejected. That gives api general internet access and
  breaks gate E-no-internet.
- **An allowlist in `.env`:** rejected. A server setting could widen egress without review.
