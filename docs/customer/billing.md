# Subscriptions and plan limits (Phase 5C): mechanism built, charging OFF

## What exists

- **Plans** `free`, `pro`, `agency` (`billing_plans`, migration 0027). Each has limits: websites,
  manual scans per day, scans at once, and the module tier (a module whose `min_plan` ranks above
  the account's plan is left out of its scans). Admins edit them in Admin → Billing (audited).
  All three are **seeded with today's behaviour** (25 sites, no practical scan cap), so nothing
  changes for any customer until the founder sets values. Only `free` is public.
- **Enforcement.**
  - Adding a website: the plan's site limit.
  - Manual scans: the daily limit and scans at once.
  - All scans, scheduled ones included: the module tier.
- **Trial.** Once per account, from free, only for a public plan with trial days. A daily job
  (00:15 UTC) ends expired trials and moves the account back to free. Audited as
  `billing.trial_started` and `billing.trial_ended`.
- **Manual assignment.** Admins assign a plan by e-mail with a reason, for customers billed
  outside the platform. Audited as `billing.plan_assigned`.
- **Guard.** `subscriptions` changes only in an admin or system context (DB trigger). A customer
  can never upgrade themselves.
- **Provider webhooks.** `POST /api/v1/billing/webhook/{provider}`:
  - It is exempt from the CSRF header (server-to-server) and authenticated by the provider's
    signature instead. Stripe's scheme is implemented, with a 5-minute window.
  - Each event is stored once per id (`billing_events`, body hash only).
  - `customer.subscription.*` events tagged with `metadata.guardhub_user_id` and
    `metadata.guardhub_plan` update the subscription.
  - While charging is off, for another provider, or with a missing or invalid signature it
    answers a quiet `404` and logs at info (charging off, unknown provider) or warning (bad
    signature), below the Sentry event level: no 5xx, no error report, no `api_errors` count.
    Signed events from the configured provider are processed as before.

## Taking money (the founder's gate)

Charging is live only when all of these are set **on the server** (never in the repository):

| Setting | Meaning |
|---|---|
| `BILLING_CHARGING_ENABLED=true` | the founder's switch |
| `BILLING_PROVIDER` | e.g. `stripe` (the first supported webhook format) |
| `BILLING_WEBHOOK_SECRET` | the provider's webhook signing secret |
| `BILLING_API_KEY` | the provider's secret API key, used by the checkout |
| `BILLING_PRICE_IDS` | `pro=price_...,agency=price_...`: the provider price for each paid plan |
| `BILLING_EGRESS_PROXY` | the CONNECT egress proxy the API reaches the provider through (default `http://billing-egress:8888`, ADR-0010) |
| `IYZICO_API_KEY`, `IYZICO_SECRET_KEY`, `IYZICO_BASE_URL` | iyzico sandbox keys and base URL (server `.env` only; base URL defaults to the sandbox) |

Prices and the plan line-up are the founder's decision and live with the provider: no price is
in the repository or shown by GuardHub; the provider's page shows it.

## The checkout (built, inert)

- `POST /api/v1/billing/checkout {plan}` answers `409 billing_not_live` unless charging is live,
  the provider is `stripe`, the API key is set and the plan has a price in `BILLING_PRICE_IDS`.
  The plan must be public and above the customer's current plan (`422 plan_not_available`).
- When it is live, the API creates a Stripe Checkout Session (subscription mode, one line item,
  `subscription_data.metadata.guardhub_user_id` / `guardhub_plan`, the signed-in e-mail), and
  returns only Stripe's URL. The browser follows it only if it is `https://checkout.stripe.com/…`.
- The plan changes only when the signed webhook `customer.subscription.*` arrives; the return
  page (`/account/plan?checkout=done|cancelled`) never changes anything by itself.
- `/account/plan/checkout?plan=…` shows the plan's limits and, while charging is off, only
  "Payments are not switched on" with no button. The plan page links to it only for the plans in
  `checkout_plans` (empty while off).

### Switching it on (the founder, on the server)

1. Create the products and prices in the provider; set `BILLING_PRICE_IDS`.
2. Set `BILLING_PROVIDER=stripe`, `BILLING_API_KEY`, `BILLING_WEBHOOK_SECRET` (webhook URL
   `https://guardhub.dev/api/v1/billing/webhook/stripe`, events `customer.subscription.*`).
3. Add the provider's API host to the `billing-egress` allowlist. Today it allows only
   `sandbox-api.iyzipay.com`. Adding a host, e.g. the live `api.iyzipay.com`, is a reviewed
   change to `docker-compose.yml`, ADR-0010 and gate E-billing together, never a server setting.
4. Make the paid plans public (Admin → Billing), set `BILLING_CHARGING_ENABLED=true`, recreate
   the serving colour's api and re-run gates A–K.

Until then customers upgrade by contacting GuardHub and an admin assigns the plan.

## iyzico subscriptions (sandbox; built, customer purchase off)

Payment model: iyzico's hosted **Subscription Checkout Form**
(`/v2/subscription/checkoutform/initialize`). GuardHub never receives card data and does not use
the direct card API. Code: `apps/api/guardhub_api/billing/iyzico_subscriptions.py`.

- **Catalogue.** One product (`GuardHub`) and two monthly TRY plans:
  - `starter` (Başlangıç), 499 TRY;
  - `pro`, 1499 TRY.

  They are created once per environment, and the reference codes iyzico returns are stored in
  `iyzico_catalog`. A plan is changed by its reference code. `guardhub_plan` is the GuardHub plan
  a live subscription will give (`starter` → `pro`, `pro` → `agency`). Applying a plan is a
  go-live step, not done today.
- **State comes only from iyzico.** Every status is re-fetched server to server through
  `billing-egress` (ADR-0010), using `GET /v2/subscription/checkoutform/{token}` and
  `GET /v2/subscription/subscriptions/{ref}`:
  - **Callback** (`POST /api/v1/billing/iyzico/callback`, the browser after the form): the
    token must be one GuardHub issued. The POSTed fields are never trusted.
  - **Webhook** (`POST /api/v1/billing/webhook/iyzico`, inbound, not egress): only a trigger.
    - It always answers `200 {"result":"ok"}`.
    - Unknown or malformed references are ignored with no re-fetch and no write.
    - Each notification is processed once (`billing_events`).
    - Re-fetches are limited to one per subscription per 30 s, and callers to 120 per minute.
    - When `X-IYZ-SIGNATURE-V3` is present and `IYZICO_MERCHANT_ID` is set, the signature must
      verify (HMAC-SHA256 over merchantId + secretKey + iyziEventType + subscriptionReferenceCode
      + orderReferenceCode + customerReferenceCode). Otherwise the re-fetch alone decides.
  - **Reconcile:** the api process, one tick per minute across processes and colours (Redis
    lock). It re-fetches open subscriptions every `IYZICO_RECONCILE_SECONDS` (default 900) and
    any row a notification flagged. Correctness never depends on webhook delivery.
- **Status mapping** (iyzico → billing status): ACTIVE → active, PENDING → pending,
  UNPAID → past_due, UPGRADED → upgraded, CANCELED → canceled, EXPIRED → expired. A form that
  failed or was left open for 45 minutes → failed.
- **Tenant isolation.** `iyzico_subscriptions` rows belong to a tenant (`user_id`). With RLS, a
  tenant reads only its own rows and only an admin or system context writes.
- **Customer purchase is off.** There is no customer route: a checkout starts only from the
  operator CLI, against the sandbox, for the synthetic test tenant
  `iyzico-sandbox-e2e@guardhub.invalid` (disabled, no login). Test rows are marked `test` and
  never change a plan. The customer flow opens with go-live + consent.
- **Operator CLI**, run in the serving api container. It is sandbox-only and prints no keys:

  ```
  python -m guardhub_api.billing.iyzico_ops catalog | test-tenant | test-checkout --plan starter
  python -m guardhub_api.billing.iyzico_ops sync --id <uuid> | reconcile | cancel-test --id <uuid> | show
  ```
- **Settings:** `IYZICO_API_KEY`, `IYZICO_SECRET_KEY`, `IYZICO_BASE_URL` (sandbox default),
  `IYZICO_MERCHANT_ID` (not secret; enables the signature layer), `IYZICO_RECONCILE_SECONDS`.
- **iyzico panel (founder):** for webhooks, set the subscription notification URL to
  `https://guardhub.dev/api/v1/billing/webhook/iyzico`. To receive `X-IYZ-SIGNATURE-V3`, ask
  iyzico to enable the webhook signature.
