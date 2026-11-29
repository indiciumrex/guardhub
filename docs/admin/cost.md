# Cost & resource visibility (§19)

Code: `apps/api/guardhub_api/cost/` (`aggregate.py` the math, `prices.py` the unit prices,
`service.py`, `router.py`), web `/admin/cost` (nav: Monitoring → Cost & resources). No migration:
the unit prices are one `platform_settings` row.

> **This is an internal resource estimate, not customer billing.** Nothing here charges,
> invoices or changes what a customer pays, and it does not touch the billing code. Taking money
> is a separate go-live gate that stays closed.

## What is shown, and where each number comes from

Only metrics GuardHub already records. When a figure is not recorded, the API returns `null` and
the page says **not recorded**; it is never estimated or shown as zero.

| Figure | Source | Recorded? |
|---|---|---|
| Scans, by outcome (completed, failed, timed out, cancelled, not finished) | `scans.status`, `scans.error` (`timeout` = timed out) | yes |
| Scan time (total, p50, p95) | `scans.finished_at − scans.started_at`, wall-clock, whole scan | yes, for scans with both timestamps (`timed_scans`) |
| Queue wait (p50, p95) | `scans.started_at − scans.created_at` | yes, for started scans |
| Findings | `findings` rows of the scans in the period, per scan and check | yes |
| Requests sent | `active_request_log`, outcome `sent` or `error` (`error` went out but got no answer) | **active tests only**, kept **30 days** (migration 0018) |
| Requests not sent | `active_request_log`, outcomes `scope_refused`, `budget`, `breaker`, `killed` | active tests only, 30 days |
| Requests of passive scans | — | **not recorded** (the scanner has a per-scan budget, `SCANNER_MAX_REQUESTS_PER_SCAN`, but does not report a count) |
| Time per check / module | — | **not recorded** (a scan runs its checks in parallel; only the whole scan is timed) |

`active_scans` counts scans that included an active check; `request_logged_scans` counts the
scans whose request log is still kept. "Recorded for X of Y active-test scans" on the page is
those two numbers: the difference is active scans older than the 30-day retention.

Percentiles use the nearest-rank method. The period is 7, 30 or 90 days of scan *creation* time.
At most 50,000 scans per period are read (`truncated` is set beyond that).

### Per customer

One row per account that started scans (`scans.user_id`): customers, admin accounts (owner and
observe scans) and scans without an account (public scans). E-mail addresses are masked exactly
like the reports (`reports/export.py: mask_email`); a customer row links to
`/admin/customers/{id}`. At most 500 rows.

### Per module

One row per check seen in the period: runs (scans that included it), could not run
(`scans.failed_checks`), findings, and — for active checks while the log is kept — requests.
**Counts only**: scan time is per scan, never attributed to a module.

### Longest scans

The ten scans with the longest scan time, with masked site, account, outcome, checks, findings
and recorded requests.

## Unit prices and the estimate

Default: **no unit prices** → the page shows "No unit prices set" and no money figure anywhere.

An admin with `config.manage` can set, on `/admin/cost`:

- a currency (three-letter code, default EUR),
- a price per scan minute (applied to total scan wall-clock time),
- a price per 1,000 requests (applied to recorded requests only).

Prices are decimals ≥ 0 and ≤ 1,000,000 with at most 6 decimal places; an empty price is "not
set". Estimate = scan minutes × price per minute + recorded requests / 1000 × price per 1,000
requests, rounded to cents. A part whose price is not set, or whose requests are not recorded,
is left out (shown as absent, not as zero). Clearing both prices removes the setting.

Every change is audited as `cost.prices_changed` with the before and after values and an optional
reason. Stored as `platform_settings` key `cost.unit_prices` (not a registry tunable, so it does
not appear on the configuration screen).

## API and permissions

| Route | Permission |
|---|---|
| `GET /api/v1/admin/cost?days=7\|30\|90` | `cost.view` (super admin, system admin, finance) |
| `PUT /api/v1/admin/cost/prices` | `config.manage` (super admin, system admin); audited |

Both are admin-only (404 otherwise) and listed in `apps/api/tests/test_rbac.py`.

## Not built (deliberately)

- No request counting for passive scans and no per-check timing: both would need scanner
  changes and new storage. Until then they are shown as not recorded.
- No customer-facing view, no invoices, no charging.
