# Support access

Admin → Customers → a customer → **Support**, and Admin → **Support access**
(`/admin/support`), 2026-11-30.

Support access lets one support admin look at one customer's scan content: their projects,
scans, findings and evidence, as the customer sees them. It is:

- **time-limited**: 15 to 240 minutes, then it ends on its own;
- **reasoned**: 10 to 500 characters, shown to the customer;
- **approved**: a critical action with step-up MFA and the two-person rule;
- **audited**: every request, approval, revocation, expiry and every single view;
- **read-only, enforced by the database**: row-level security decides what a support session
  sees, and it refuses every write.

It never signs in as the customer, never uses or copies the customer's session, never starts a
scan and never changes customer data.

- **Code:**
  - `apps/api/guardhub_api/admin/support.py`: routes, the `support.access` executor, the
    customer's own list, the expiry job.
  - `db/session.py`: `DbContext.support(admin_id, grant_id)`.
  - Migration `0033_support_access.py`.
  - Web: `components/admin/SupportViews.tsx`, `components/admin/SupportAccess.tsx`,
    `components/account/SupportAccess.tsx`, `app/admin/support/page.tsx`.
- **Tests:**
  - `tests/integration/test_support_access.py`: the RLS boundary and the API flow;
  - `tests/test_rbac.py`: the permissions and the route map;
  - `components/admin/SupportAccess.test.tsx`.

## The flow

1. **Request.** An admin with `support.request` (super admin, support) opens the customer's
   Support tab and gives:
   - a reason (10–500 characters; the customer will see it);
   - a duration (15, 30, 60, 120 or 240 minutes; the API accepts 15–240);
   - their own current authenticator code.

   `POST /api/v1/admin/customers/{id}/support-access`. The customer must be a customer account
   (`role = 'user'`). An admin who already holds active access to this customer gets
   `409 support_grant_active`.
2. **Approval.** The request goes through `approvals.require_approval` as the critical action
   `support.access` (docs/admin/rbac.md):
   - the requester needs `support.request`; the approver needs `support.approve` (super admin,
     security admin);
   - if another active admin with two-factor holds `support.approve`, the request waits
     (`202 {"pending": true, "approval": …, "grant": …}`). The requester can never approve it;
   - if nobody else can approve and the requester holds `support.approve` (the single super
     admin today), it is approved at once with the fresh code and recorded with
     `sole_approver: true`;
   - if nobody else can approve and the requester does **not** hold `support.approve` (a
     support-role admin alone), it is refused: `409 no_approver_available`.
   - the same customer cannot have two pending support requests (`409 approval_pending`).
3. **Activation.** When the approval is executed, the grant gets `approved_by`, `approved_at`
   and `starts_at` (now) and `expires_at` (now + duration). A grant revoked while it waited is
   never activated (`409 support_grant_revoked`, audited as `approval.execution_failed`).
4. **Use.** Only the admin who requested the grant can open the **Customer view**: projects →
   scans → one scan with its findings and masked evidence. A banner stays on top: *Support
   access — read-only — expires in mm:ss — reason*. When the time is up, the page refreshes and
   the view closes.
5. **End.** The grant ends at `expires_at`, or earlier when revoked. Revoking is immediate:
   - the requester can revoke their own grant (and withdraw a pending request: its approval
     becomes `rejected`);
   - anyone with `support.approve` can revoke any grant.

## The database boundary (migration 0033)

**Table `support_grants`:**

| Column | |
|---|---|
| `id` | |
| `tenant_id` | the customer (`users.id`) |
| `requested_by` | the support admin |
| `reason` | NOT NULL, 10–500 characters |
| `scope` | `read`, the only value the CHECK allows |
| `duration_minutes` | 15–240 |
| `approval_id` | the `admin_approvals` row (unique) |
| `approved_by`, `approved_at`, `starts_at`, `expires_at` | set together on activation; `expires_at - starts_at` never exceeds the duration |
| `revoked_at`, `revoked_by` | |
| `expiry_recorded_at` | when `support.expired` was audited |
| `created_at` | |

RLS: the admin and system contexts read it; **only the system context writes it** (the service
writes in the system context, after the permission checks).

**The `support` context.** `DbContext.support(admin_id, grant_id)` sets, for the transaction:

- `app.role = 'support'`;
- `app.user_id` = the admin;
- `app.support_grant` = the grant id.

`app_is_privileged()` is unchanged (`'admin'`, `'system'`): a support context is **not**
privileged, so every table that relies on it is closed to support.

**`app_support_tenant()`** (SECURITY DEFINER, STABLE, `search_path` pinned) returns the grant's
customer only if **all** of these hold, otherwise NULL:

- the role is `support`;
- the grant in `app.support_grant` exists (a malformed value counts as none);
- `requested_by = app_user_id()` (another admin holding the id gets nothing);
- `scope = 'read'`;
- `approved_at` is set and `revoked_at` is not;
- `starts_at <= now() < expires_at`.

**Policies on scan content:** `projects`, `target_verifications`, `scans`, `findings` and
`evidence` each get five policies (existing policies are untouched):

| Policy | Kind | Effect |
|---|---|---|
| `<table>_support_read` | permissive, SELECT | support may read rows of `app_support_tenant()` (findings and evidence through their scan) |
| `<table>_support_scope` | restrictive, SELECT | a support context sees **only** those rows, not even the admin's own account's rows via `app_user_id()` |
| `<table>_support_no_insert` / `_no_update` / `_no_delete` | restrictive | a support context never writes, whatever another policy's `WITH CHECK` allows |

The integration tests prove each of these against a real database:

- no grant, an unapproved, expired, not-yet-started or revoked grant: 0 rows everywhere;
- another admin with the same grant id: 0 rows;
- a grant for customer A shows exactly A's rows (the same counts the customer sees) and never
  customer B's or the admin's own;
- INSERT fails, UPDATE and DELETE touch no row, and the grant table itself cannot be written.

## Audit

Every row targets the **customer's id**, so it also appears on the customer's Activity tab.

| Action | When | Metadata |
|---|---|---|
| `support.requested` | a request is stored | grant, approval, minutes, reason, pending |
| `support.approved` | the grant becomes active | grant, until, minutes, reason, approval, approved_by, sole_approver |
| `support.viewed` | **every** read in the customer view | grant, view (`projects`, `scans`, `scan`), project / scan id, count |
| `support.revoked` | revoked or withdrawn | grant, was (`active` / `pending`), own |
| `support.expired` | once per grant that ran out (job every 5 minutes, and on each list) | grant, expired_at |

Plus the approval rows (`approval.requested`, `approval.approved`, `approval.executed`, …) as for
every critical action. The `support.viewed` row is written in the same transaction as the read:
if it cannot be written, the read fails.

## What the customer sees

- **In the app, while access is active:** a notice above every page of their panel: *GuardHub
  support has read-only access to your account until … (UTC). Reason: …*, with a link to the
  details.
- **Account → Security → Support access to your account:** every request and grant on their
  account: when, who (always "GuardHub support"), the reason, the duration, until when, and the
  status (requested, active now, ended, ended early, not approved).

`GET /api/v1/account/support-access` returns no admin id, e-mail or name. The existing
notification mechanism sends e-mail/Slack alerts about scans only (`notifications`,
`notification_events`), so no e-mail is sent; the in-app notice and the list are the
notification.

## Endpoints

| Route (`/api/v1`) | Permission | |
|---|---|---|
| `POST /admin/customers/{id}/support-access` | `support.request` | request (critical action) |
| `GET /admin/customers/{id}/support-access` | `tenants.view` | this customer's grants, active first |
| `GET /admin/support/grants?status=` | `tenants.view` | all grants, active first |
| `POST /admin/support/grants/{grant_id}/revoke` | `tenants.view` + (own grant with `support.request`, or `support.approve`) | revoke / withdraw |
| `GET /admin/support/grants/{grant_id}/projects` | `support.request` + own active grant | customer view |
| `GET /admin/support/grants/{grant_id}/projects/{project_id}/scans` | `support.request` + own active grant | customer view |
| `GET /admin/support/grants/{grant_id}/scans/{scan_id}?locale=` | `support.request` + own active grant | customer view (findings + masked evidence) |
| `GET /account/support-access` | the signed-in customer | their own list |

The customer-view routes live under `/admin/support/…`, not `/admin/customers/…`: the unit test
that keeps `/admin/customers` responses metadata-only still holds.

## What the plain admin context can still read

Support access is the controlled path to a customer's **content**. The plain admin RLS context
(`app.role = 'admin'`, every console role) is unchanged by this change. It still reads, for the
existing operations pages:

| Page / endpoint | What it reads | Why |
|---|---|---|
| Overview, monitoring, module stats (`/admin/overview`, `/monitoring`, `/modules/stats`) | counts of scans and findings by status, severity and module | operations health |
| Orchestration (`/admin/orchestration`) | queue and scanner state, active-test locks | safety |
| Scans (`/admin/scans`, `/admin/scans/{id}`) | scan rows: target URL, project name, status, timings, failed checks, the owner's e-mail | running, cancelling and re-running scans |
| Score explained (`/admin/scans/{id}/risk`) | the scan's findings: check, key, severity, title | explaining a score |
| Findings triage (`/admin/findings`) | findings grouped by fingerprint across all customers, the latest one's title, target URL and **evidence location** (the URL where it was seen) | triage of the scanner's output |
| Reports (`/admin/reports/…`) | aggregates over findings and scans | platform reports |
| Customers (`/admin/customers…`) | metadata and counts only (docs/admin/tenants.md) | account management |

What now **requires a grant**: a customer's projects list with their settings, their scan
history per project, and a scan's full findings as the customer reads them (summary, why, fix)
**with the masked evidence body** (`redacted_payload`). No admin page shows these outside a
support grant.

### Evidence: considered, not tightened (residual)

The goal was to stop the plain admin context from reading `evidence` at all, if no admin path
needs it. One does: **findings triage** (`admin/center.list_findings`) joins `Evidence` to show
the latest finding's `location`. So the `evidence` RLS policy is left unchanged, and the admin
context can still read evidence rows at the database level.

In code, no admin path reads `redacted_payload` (the evidence body): it is only decrypted by
`scans/service.build_view`, which serves the customer (own scans), the anonymous token holder of
a public scan, and the support context. Closing the residual needs triage to stop reading
`Evidence.location` (for example, a location column copied onto the finding at ingest), and then
a policy that leaves `evidence` to the user, anon, system and support contexts. That is a
follow-up.

### Other residuals

- In a support context `app.user_id` is the admin's id (the grant check needs it). Tables
  outside the five above that key on `user_id = app_user_id()` (for example the admin's own
  notification settings) are therefore visible to a support context as the admin's **own** rows.
  The support routes never query them; the five content tables are scoped strictly.
- `now()` is the transaction's start time: a read that started a moment before `expires_at` can
  finish just after it. Support transactions are single short reads.
- A super admin can still use customer-facing endpoints with their own session; those check
  ownership (`scan.user_id == the caller`), so they do not reach other customers' content.

## Unchanged

- §9.2 ownership proof, the active-test locks, the kill switch, the observe-scan boundary.
- The go-live gates stay closed: customer active testing, `CUSTOMER_ACTIVE_SSRF_GO`, taking
  money.
- Support access cannot start scans, change modules, limits, keys or sessions, or change any
  customer data: those routes need other permissions, and the support context cannot write.
