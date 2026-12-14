# Customers (tenants)

Admin → Customers (`/admin/customers`, API `/api/v1/admin/customers…`), 2026-11-30.

**What a tenant is.** A tenant is one customer account: a row in `users` with `role = 'user'`.
GuardHub has no organisation table, so one account is one tenant. Admin accounts are never
tenants.

- **Code:**
  - `apps/api/guardhub_api/admin/tenants.py`: the admin routes, the critical-action executors and
    the customer's one-time link.
  - `tenants/policy.py`: module overrides and custom limits, read where scans and limits are
    decided.
  - `tenants/exports.py`: the data export (job, customer routes, purge).
  - Migration `0032_tenants.py`.
- **Tests:**
  - `tests/test_tenants_unit.py`;
  - `tests/integration/test_tenants.py`;
  - the route map in `tests/test_rbac.py`.

## Data boundary

Every tenant endpoint returns metadata and aggregates only: counts, dates, plan, statuses. It
never returns:

- finding content;
- evidence;
- request or response data.

A unit test walks every `/api/v1/admin/customers` response model and fails if one carries such a
field. An integration test also checks that a marker stored in a finding, its evidence and its
site address never appears in any tenant response.

Looking at a customer's content is a separate, controlled path: **support access**
([support-access.md](support-access.md)), on the Support tab. Its customer-view routes live
under `/api/v1/admin/support/…`, so this boundary still holds for every `/admin/customers`
route.

## Permissions

- `tenants.view` reads. It is held by super admin, system admin, security admin and support.
- `tenants.manage` changes. It is held by super admin only.

Every route depends on `rbac.require(...)`; the route→permission map test lists them.

These four are **critical actions** (`admin/approvals.py`): a reason, the acting admin's own
current authenticator code, and a second admin's approval when another super admin can give it.

- `tenant.suspend`;
- `tenant.unsuspend`;
- `tenant.archive`;
- `tenant.unarchive`.

## Pages

**List** (`/admin/customers`). Each customer shows:

- e-mail, name and company;
- created, last sign-in and last activity (the latest of last sign-in and last scan);
- plan;
- sites;
- scans in the last 30 days;
- open findings: the count from the latest completed scan of each site;
- status: active, suspended, archived or disabled.

You can search, filter by status and plan, and sort. Archived customers have their own view.

**Detail** (`/admin/customers/{id}`) has six tabs:

- **Overview:** account facts, plan and subscription status, open findings by severity
  (counts), usage against limits and what remains, details and internal note, suspend and
  archive.
- **Modules & limits:** custom limits, and the per-module override with what would run in the
  next scan.
- **Access:** API keys (revoke one or all) and active sessions (end all).
- **Data export:** request an export for the customer, with status and history.
- **Activity:** audit rows whose target is this customer.
- **Support:** support access: request it, the grants with their countdown and revoke, and the
  read-only customer view while your own grant is active
  ([support-access.md](support-access.md)).

## Creating a customer

Admins never choose or see a customer's password. Both ways produce a one-time link:

- `ghc_` + 32 random bytes;
- only its keyed hash (pepper) is stored, in `customer_invites`;
- valid for 72 hours, shown once to the admin.

This mirrors the admin invitation in `admin/people.py`. There are two ways:

- **Invitation:** the account is created when the person opens the link and sets a password.
- **Direct:** the account is created now with no usable password (a value that is never a
  valid hash). The admin can set its name, company, modules and limits first. A new link can be
  made while no password is set.

The person opens `/account/customer-invite?token=…` and sets a password (the registration
policy). Then they sign in and set up two-factor like every account.

- A used, revoked or expired link answers `404 customer_invite_invalid`.
- A new link for the same e-mail revokes the older one.
- The link endpoints are rate-limited per IP.

## Editing

Display name, company and an internal note. The note:

- is stored in `tenant_profiles`, which is admin/system only by RLS;
- is never returned to the customer;
- is audited as "changed", never by its text.

## Suspend and archive

Both reuse the existing disable mechanism (`users.disabled_at`):

- every session ends at once;
- sign-in is refused, only after the right password;
- the account's API keys stop;
- its scheduled scans are held.

**Suspend** also stores the reason. Sign-in answers `403 account_suspended`.

**Archive** is soft:

- the customer is hidden from the default list;
- sign-in answers `403 account_archived`;
- schedules are held;
- every row is kept.

Nothing is ever hard-deleted. Both are reversible (`tenant.unsuspend`, `tenant.unarchive`).

`tenant_profiles.holds_disable` records whether the suspension or archive set `disabled_at`.
Lifting the last hold clears it again, but it never undoes a plain "disable" that an admin set
before on Admin → Users. Users → Enable refuses (`409 tenant_held`) while a customer is suspended
or archived, so the critical action cannot be bypassed.

## Module overrides

Table `tenant_module_overrides`: `user_id`, `module_key`, `enabled`, `set_by`, `set_at`. Admin
and system only.

- **Off** removes a module from this customer's scans, whatever the global switch says.
- **On** adds a module that is off for everyone. It is accepted, and applied at scan time,
  only when:
  - the module passes its accuracy gate (`accuracy.may_enable`, the same rule as the global
    switch);
  - it is not in maintenance.

  An On override also ignores the module's minimum plan.
- **An `active_*` module can never be overridden, neither on nor off.** Customer active testing
  is a separate go-live gate (ADR-0008) and stays closed. An override must never open it. This
  holds in three places:
  - the API refuses it (`422 override_active_module`);
  - the database refuses an On row for an `active_*` key (CHECK);
  - the scan-time selection (`tenants/policy.apply_overrides`) ignores any stored override of
    an active module.

**Where it is enforced:** `scans/service.create_and_enqueue`, after the global switches and the
plan tier, for every scan of a customer account (manual, scheduled, API key). Observe-only scans
have no customer and are unchanged.

## Custom limits

Table `tenant_limits`: `user_id`, plus a nullable override for each limit that exists in code:

- `max_sites`;
- `scans_per_day` (manual scans);
- `concurrent_scans`.

NULL keeps the plan's value; `0` allows none. There is no separate limit on scheduled scans in
code, so none is offered.

`billing.limits_for` merges them. So they are enforced exactly where the plan limits are:

- new sites and claimed scans;
- manual scans per day;
- concurrent scans.

The customer's own plan page shows the effective values too. The Overview tab shows used,
limit, remaining and the source (plan or custom).

## Data export

There was no customer self-export, so a minimal one is built.

**What it contains.** A JSON bundle (`guardhub-export/1`) of the customer's own account,
projects, scans and findings. It is built by the `build_customer_export` job (api-jobs), in the
customer's own RLS context. Evidence bodies are not included.

**Where it is stored.** `customer_export_files`, whose RLS lets only the owning customer (user
context) and the system context read it. An admin context cannot read it, even directly.

**Who can download it.** Only the customer: `GET /api/v1/exports/{id}/download` on Account →
Security → Your data, for 7 days. A daily job (`purge_customer_exports`, 03:25 UTC) then deletes
the file and marks the export `expired`.

**What an admin can do.** An admin with `tenants.manage` can request an export **for** the
customer. It arrives in the customer's account. The admin sees only its status, size and times.

**Customer requests.** A customer can also request their own export: at most 3 a day, one at a
time.

## Password reset

A customer who has a password can reset it from the sign-in page ("Forgot password?"). An admin
with `tenants.manage` can also e-mail them a reset link (`POST /customers/{id}/password-reset`,
a reason is required): the link goes only to the customer's mailbox, the admin never sees it,
and the customer's sessions end at once. The link (`ghpw_` + 32 random bytes, only its keyed hash
stored, migration 0051) works once, for 30 minutes; a newer link replaces an older one. A reset
ends every session and refuses every token issued before it; two-factor stays as it is. An
account without a password gets the set-password link instead.

## Audit

| Action | When |
|---|---|
| `tenant.created` | a direct account is created |
| `tenant.invited` | a link is created (also a renewed one) |
| `tenant.invite_revoked` | a link is revoked |
| `tenant.invite_accepted` | the person sets their password |
| `tenant.updated` | name, company or note changed (field names only) |
| `tenant.suspended` / `tenant.unsuspended` | with the reason, approval id and approver |
| `tenant.archived` / `tenant.unarchived` | with the reason, approval id and approver |
| `tenant.module_override` | `module`, `from`, `to` |
| `tenant.limits` | each changed limit, as `before -> after` |
| `tenant.api_keys_revoked` | count, one or all |
| `tenant.sessions_ended` | count |
| `tenant.password_reset_sent` | a reset link was e-mailed to the customer (with the reason; never the link) |
| `auth.password_reset_requested` / `auth.password_reset` | the customer asked for a link / reset the password with it (`via`: self or admin) |
| `tenant.export_requested` | by an admin or the customer |
| `tenant.export_ready` / `tenant.export_downloaded` | — |

## Unchanged

The following are untouched:

- §9.2 ownership proof;
- the active-test locks and the kill switch;
- the observe-scan boundary.

The three go-live gates stay closed:

- customer active testing;
- `CUSTOMER_ACTIVE_SSRF_GO`;
- taking money.
