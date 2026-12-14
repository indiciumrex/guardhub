# Subscriptions and plan limits: iyzico checkout built, charging OFF

## What exists

- **Plans** `free`, `starter`, `pro`, `internal_full` (`billing_plans`, migrations 0027 and
  0046; `starter` and `pro` match the iyzico catalogue, Başlangıç and Pro). Each has limits:
  websites, manual scans per day, scans at once, the monitoring schedules it allows, and the
  module tier. Admins edit limits in Admin → Billing (audited). Only `free` is public;
  `internal_full` (every module, generous limits) is for GuardHub's own accounts and is never
  public or sold.
- **Plan → modules (entitlements, `billing/entitlements.py`).** A module runs for an account only
  when its `min_plan` ranks at or below the account's plan:
  - `free`: the passive core (exposed secrets, open admin/debug endpoints, security headers,
    HTTP hardening, TLS certificate and configuration, e-mail DNS, information leaks, exposed
    files);
  - `starter`: every passive and repository check;
  - `pro` and `internal_full`: every module, active tests included. Active checks never need
    less than `pro`, whatever their row says.
  A plan only decides which modules an account gets. It never opens a safety gate: ownership
  proof (§9.2), the active-testing locks, customer go-live and consent apply on every plan.
- **Plan → schedules.** Every plan starts with weekly and daily (today's behaviour); an admin
  can narrow a plan to weekly in Admin → Billing (audited). Choosing a
  schedule the plan lacks is refused (`plan_frequency_not_included`); a stored daily schedule on
  a weekly-only plan runs weekly, and runs daily again after an upgrade.
- **Enforcement.**
  - Adding a website: the plan's site limit.
  - Manual scans: the daily limit and scans at once.
  - All scans, scheduled ones included: the module tier.
  - Customer active testing: one more lock, `plan` (needs `pro`), next to the existing ones.
- **What the customer sees.** Account → Plan shows the plan, its limits and usage, the
  schedules, and "What your plan covers": the switched-on modules it includes and the plan each
  missing one needs.
- **Trial.** Once per account, from free, only for a public plan with trial days. A daily job
  (00:15 UTC) ends expired trials and moves the account back to free. Audited as
  `billing.trial_started` and `billing.trial_ended`.
- **Manual assignment (super admin only, `plans.assign`).** Admin → Customers → a customer →
  Plan, or Admin → Billing by e-mail, with a reason. Works with charging off and no provider.
  Audited as `billing.plan_assigned` (actor, time, `from` → `to`, `source: manual`).
  `billing/entitlements.py:set_plan` is the only writer of the plan field.
- **Automatic assignment (later).** An iyzico subscription that becomes ACTIVE (live, not a test
  row) calls the same writer (`source: provider`) through `billing.service.apply_provider_plan`,
  which does nothing while charging is off. A provider can only set `starter` or `pro`.
- **Guard.** `subscriptions` changes only in an admin or system context (DB trigger). A customer
  can never upgrade themselves.
- **One payment provider: iyzico.** The earlier Stripe scaffolding (checkout session, Stripe
  webhook format, `BILLING_PROVIDER`, `BILLING_API_KEY`, `BILLING_WEBHOOK_SECRET`,
  `BILLING_PRICE_IDS`, `BILLING_API_URL`) is removed. `POST /api/v1/billing/webhook/{provider}`
  serves `iyzico` only; any other provider is a quiet `404`.

## Taking money (the founder's gate)

Real money is taken only when **all** of these hold, set **on the server** (never in the
repository):

| Setting | Meaning |
|---|---|
| `BILLING_CHARGING_ENABLED=true` | the founder's switch |
| `IYZICO_API_KEY`, `IYZICO_SECRET_KEY` | live iyzico keys (server `.env` only) |
| `IYZICO_BASE_URL=https://api.iyzipay.com` | the live host (default: the sandbox) |
| `KVKK_NOTICE_VERSION`, `KVKK_NOTICE_SHA256` + the file in `LEGAL_DIR` | the published KVKK notice (below) |
| `BILLING_EGRESS_PROXY` | the CONNECT egress proxy the API reaches iyzico through (default `http://billing-egress:8888`, ADR-0010) |

`billing-egress` admits only `sandbox-api.iyzipay.com` today. Admitting the live host is the
separate go-live PR (compose file, ADR-0010 and gate E-billing together), never a server
setting. Until then live charging cannot work even with every setting above.

## The customer checkout (built; closed)

`/account/plan/checkout?plan=…` → **1. KVKK notice** → **2. billing details** → **3. iyzico's
Subscription Checkout Form** in the page. Code: `billing/checkout.py`,
`components/customer/CheckoutFlow.tsx`.

- **Where it opens** (`billing.service.checkout_environment`, one source for the plan page, the
  checkout and the landing page's `purchasable`):
  - **live**: charging is live (above) and the KVKK notice is published;
  - **sandbox rehearsal**: the sandbox host, the KVKK notice published, and the user listed in
    `IYZICO_SANDBOX_CHECKOUT_USER_IDS` (comma-separated ids; empty = nobody). Its rows are test
    rows: no real money, the plan never changes, the return page says so;
  - otherwise nowhere: `POST /api/v1/billing/checkout` answers `409 billing_not_live`, the plan
    page offers no checkout and the page says payments are not switched on.
- **KVKK gate.** The notice is published like the active-testing terms: the founder places
  `kvkk-<version>.txt` (+ `kvkk-<version>.tr.txt`) in `LEGAL_DIR` and sets
  `KVKK_NOTICE_VERSION`, `KVKK_NOTICE_SHA256` (the English file) and `KVKK_NOTICE_SHA256_TR` (the
  Turkish file). A missing or changed English file means "not published" (`GET
  /api/v1/legal/kvkk` answers 404) and no checkout opens; the Turkish text is shown only when
  its own pin matches, otherwise the English one is. The buyer must tick the consent; the
  request carries the version and the SHA-256 of the text the buyer was shown, which must match
  (`422 kvkk_consent_required`). Each acceptance is stored in `kvkk_consents` (user, version, the
  shown text's SHA-256, language, time; insert-only) and tied to its checkout row
  (`iyzico_subscriptions.kvkk_consent_id`). Audited as `billing.kvkk_accepted`.
- **Buyer details** (what iyzico requires in Turkey): first and last name, Turkish identity
  number (checksum-validated), Turkish mobile phone (stored as `+905…`), billing address, city,
  optional 5-digit postal code. Stored in `billing_profiles`, sealed with the application keyring
  (AES-GCM, the tenant id as associated data; listed for key rotation and the restore drill),
  RLS: the tenant's own row. They go only to iyzico's checkout request; they are never logged or
  written to the audit trail. `GET /api/v1/billing/buyer` prefills the form for the owner, with
  the identity number masked to its last two digits (it must be entered again).
- **Checks** (`422 plan_not_available`, `409 subscription_exists`): the plan is public, paid,
  above the current plan and in the iyzico catalogue of that environment; the account has no
  active, pending or past-due subscription there. At most 5 checkouts per account per hour.
- **The form.** The API returns iyzico's `checkoutFormContent`. The page accepts only inline
  scripts and `https://*.iyzipay.com` scripts from it, runs them with the page's CSP nonce, and
  only this page's CSP admits iyzico's hosts (scripts, styles, images, fonts, API calls, frames,
  3-D Secure form posts). Card data goes from the buyer to iyzico only.
- **The outcome** comes from iyzico: the callback re-fetches the form result and the
  subscription; the webhook and the reconcile keep it in sync (below). A live, non-test row that
  becomes ACTIVE sets the plan (`apply_provider_plan`, only while charging is live). The return
  page (`/account/plan?checkout=done|cancelled[&test=1]`) never changes anything by itself.

Until it opens, customers upgrade by contacting GuardHub and an admin assigns the plan.

## iyzico subscriptions

Payment model: iyzico's hosted **Subscription Checkout Form**
(`/v2/subscription/checkoutform/initialize`). GuardHub never receives card data and does not use
the direct card API. Code: `apps/api/guardhub_api/billing/iyzico_subscriptions.py`.

- **Catalogue.** One product (`GuardHub`) and two monthly TRY plans:
  - `starter` (Başlangıç), 499 TRY;
  - `pro`, 1499 TRY.

  They are created once per environment, and the reference codes iyzico returns are stored in
  `iyzico_catalog`. A plan is changed by its reference code. `guardhub_plan` is the GuardHub plan
  a live subscription will give (`starter` → `starter`, `pro` → `pro`). It is applied through the
  automatic path above, only once charging is live.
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
- **Who starts a checkout.** The customer checkout above, or the operator CLI against the
  sandbox for the synthetic test tenant `iyzico-sandbox-e2e@guardhub.invalid` (disabled, no
  login; its buyer goes through the customer checkout's own validation and mapping). Test rows
  are marked `test` and never change a plan; operator test rows return to Admin → Billing.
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
  **Admin → Billing → iyzico** shows the URL to paste and the **last notification**: when it
  arrived, its event type and what GuardHub did (re-fetched, signed + re-fetched, repeat, queued
  for reconcile, set aside, bad signature). No reference code, amount or customer is kept there
  (Redis, 90 days). A sandbox payment followed by "Re-fetched" or "Signed, re-fetched" means the
  panel slot is right; nothing arriving means the URL is in the wrong slot.
