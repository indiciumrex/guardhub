# Admin RBAC: roles, permissions, step-up MFA and approvals

The admin console (`/admin`, API `/api/v1/admin/*`) has console roles. Today there is one
admin, a super admin, but every route and every critical action already goes through the rules
below.

- **Code:**
  - `apps/api/guardhub_api/auth/rbac.py`: the matrix, `require` and the critical actions.
  - `auth/stepup.py`: the code check.
  - `admin/approvals.py`: approvals.
  - Migration `0031_admin_rbac.py`.
- **Tests:**
  - `tests/test_rbac.py`: the table, the route map, deny by default.
  - `tests/integration/test_admin_rbac.py`.

## How a request is checked

1. **A full two-factor session.** No change.
2. **`users.role = 'admin'`, re-read from the database on every request.** Anyone else gets
   `404`, so the console cannot be discovered. RLS still keys on `users.role`
   (`app_is_privileged()`), so the data boundary is unchanged.
3. **The console role (`users.admin_role`), also re-read on every request, must grant the
   route's permission.** Otherwise: `403 permission_denied`.

**Deny by default.** These get no permission at all:

- an admin without a console role (`NULL`);
- an unknown role;
- an unknown permission.

Every `/api/v1/admin/*` route depends on `rbac.require(<permission>)`. A unit test walks the
FastAPI app and fails the build when a route has none, or when the route→permission map below
changes without the test being updated.

**The trusted-domain, verified-site and observe routes** use `require(..., hidden=True)`: they
answer `404` (instead of `401`/`403`) to everyone who is not an admin with two-factor. The
observe routes also still need the `SUPER_ADMIN_IDS` list.

## Roles

| Role | For |
|---|---|
| `super_admin` | Everything. The only role that assigns roles and invites admins. |
| `system_admin` | Platform operations: modules, scans, configuration, integrations, alerts. |
| `security_admin` | Accounts, sessions, two-factor resets, triage, audit, the kill switch. |
| `module_manager` | Module switches and settings. |
| `scan_operator` | Runs, cancels and re-runs scans; trusted domains. |
| `support` | Reads accounts and scans; requests support access ([support-access.md](support-access.md)). |
| `finance` | Plans and subscriptions (charging stays off). |
| `analyst` | Read-only: scans, findings, reports. |

**Who gets which role:**

- Migration 0031 makes every existing admin `super_admin`.
- The operator CLI (`python -m guardhub_api.admin.bootstrap promote`) gives `super_admin`;
  `demote` clears the role.
- An accepted admin invitation gives `analyst` (least privilege). A super admin then assigns
  more.

## Permission matrix

`●` = granted. **Arming the kill switch (`active.kill`) is granted to every role**: stopping
must never wait.

| Permission | super | system | security | module | scan op | support | finance | analyst |
|---|---|---|---|---|---|---|---|---|
| `console.view` | ● | ● | ● | ● | ● | ● | ● | ● |
| `active.kill` (arm) | ● | ● | ● | ● | ● | ● | ● | ● |
| `active.release` | ● | ● | ● | | | | | |
| `scans.view` | ● | ● | ● | ● | ● | ● | | ● |
| `scans.operate` | ● | ● | | | ● | | | |
| `modules.manage` | ● | ● | | ● | | | | |
| `findings.view` | ● | ● | ● | ● | ● | | | ● |
| `findings.triage` | ● | | ● | | | | | |
| `audit.read` | ● | ● | ● | | | | | |
| `users.view` | ● | ● | ● | | | ● | | |
| `users.manage` | ● | | ● | | | | | |
| `roles.assign` | ● | | | | | | | |
| `approvals.view` | ● | ● | ● | ● | | | | |
| `tenants.view` | ● | ● | ● | | | ● | | |
| `tenants.manage` | ● | | | | | | | |
| `support.request` | ● | | | | | ● | | |
| `support.approve` | ● | | ● | | | | | |
| `billing.view` | ● | | | | | | ● | |
| `billing.manage` | ● | | | | | | ● | |
| `plans.assign` | ● | | | | | | | |
| `config.view` | ● | ● | ● | | | | | |
| `config.manage` | ● | ● | | | | | | |
| `integrations.view` | ● | ● | ● | | | | | |
| `integrations.manage` | ● | ● | | | | | | |
| `reports.view` | ● | ● | ● | ● | | | ● | ● |
| `reports.manage` | ● | ● | | | | | | |
| `alerts.manage` | ● | ● | ● | | | | | |
| `intel.view` | ● | | ● | | | | | ● |
| `cost.view` | ● | ● | | | | | ● | |

`cost.view` reads cost & resource visibility ([cost.md](cost.md)).
`tenants.*` is used by customer management ([tenants.md](tenants.md)); `support.*` by support
access ([support-access.md](support-access.md)): `support.request` requests it and opens the
read-only customer view, `support.approve` approves and revokes it.

## Route → permission

| Permission | Routes (`/api/v1/admin…`) |
|---|---|
| `console.view` | `GET /me`, `/overview`, `/health`, `/ai`, `/modules`, `/modules/stats`, `/modules/{key}/changelog`, `/monitoring`, `/alerts`, `/active/kill` |
| `active.kill` | `POST /active/kill`. Releasing (`engaged: false`) is the critical action `active.release`. |
| `scans.view` | `GET /scans`, `/scans/detailed`, `/scans/{id}`, `/orchestration`, `/active/owner-scan`, `/trusted-domains`, `/sites` |
| `scans.operate` | `POST /scans/{id}/cancel`, `/scans/{id}/rerun`, `/active/owner-scan`, `/trusted-domains…` (add, verify, delete, scan), `/sites/…/reverify`; `GET`/`POST /observe-scans` |
| `modules.manage` | `PATCH /modules/{key}` (switching an `active_*` module on is critical), `PATCH /modules/{key}/config` |
| `findings.view` | `GET /findings`, `/scans/{id}/risk`, `/risk/findings`, `/risk/summary`, `/risk/settings`, `/risk/assets` |
| `findings.triage` | `PUT /findings/{fingerprint}/triage`, `/projects/{id}/criticality` (asset criticality) |
| `intel.view` | `GET /intel/status` |
| `cost.view` | `GET /cost` ([cost.md](cost.md)) |
| `tenants.view` | `GET /customers`, `/customers/invites`, `/customers/{id}`, `/customers/{id}/modules`, `/access`, `/exports`, `/activity`, `/support-access`; `GET /support/grants`; `POST /support/grants/{id}/revoke` (plus: own grant with `support.request`, or `support.approve`) |
| `tenants.manage` | `POST /customers`, `PATCH /customers/{id}`, `POST /customers/{id}/set-password-link`, `/suspend`, `/unsuspend`, `/archive`, `/unarchive` (critical), `PUT /customers/{id}/modules/{key}`, `/limits`, `POST /customers/{id}/api-keys/{key_id}/revoke`, `/api-keys/revoke-all`, `/sessions/end`, `/password-reset`, `/exports`, `POST /customers/invites/{id}/revoke` |
| `support.request` | `POST /customers/{id}/support-access` (critical: `support.access`); `GET /support/grants/{id}/projects`, `/projects/{project_id}/scans`, `/scans/{scan_id}` (only the requester's own active grant) |
| `audit.read` | `GET /audit`, `/people/security/failed-sign-ins`, `/anomaly/status` ([anomaly.md](anomaly.md)) |
| `users.view` | `GET /users`, `/people/{id}/sessions`, `/people/invites` |
| `users.manage` | `POST /people/{id}/disable`, `/enable`, `/reset-two-factor`, `/sessions/end`, `/people/invites/{id}/revoke` |
| `roles.assign` | `PATCH /people/{id}/admin-role`, `POST /people/invites` |
| `approvals.view` | `GET`/`POST /approvals`, `POST /approvals/{id}/approve`, `/reject`. The action's own permission is checked as well. |
| `billing.view` / `billing.manage` | `GET /billing` / `PUT /billing/plans/{key}` |
| `plans.assign` | `PUT /customers/{id}/plan`, `POST /billing/subscriptions`: assign or change an account's plan (super admin only; audited from -> to, see [docs/customer/billing.md](../customer/billing.md)) |
| `config.view` / `config.manage` | `GET /config` / `PUT /config/settings/{key}`, `POST /config/settings/{key}/reset`, `POST /config/history/{id}/revert`, `PUT /risk/policy`, `/risk/sla` ([risk-policy-sla.md](risk-policy-sla.md)), `PUT /cost/prices` ([cost.md](cost.md)) |
| `integrations.view` / `integrations.manage` | `GET /integrations/keys`, `/integrations/traffic`, `/webhooks` / `POST /integrations/keys…`, `/webhooks…` |
| `reports.view` / `reports.manage` | `GET /reports/{kind}`, `/report-schedules` / `PUT /report-schedules/{frequency}` |
| `alerts.manage` | `POST /alerts/{id}/acknowledge`, `/resolve`, `PUT /alerts/rules/{kind}`, `POST /alerts/rules/{kind}/mute` |

## Critical actions: step-up MFA + approval

| Action | Needs | Wired |
|---|---|---|
| `admin.role_assign` | `roles.assign` | `PATCH /people/{id}/admin-role` |
| `active.release` | `active.release` | `POST /active/kill` with `engaged: false` |
| `user.admin_disable` / `user.admin_enable` | `users.manage` | `POST /people/{id}/disable`, `/enable` for an admin account |
| `user.two_factor_reset` | `users.manage` | `POST /people/{id}/reset-two-factor` |
| `module.active_enable` | `modules.manage` | `PATCH /modules/{key}` switching an `active_*` module on |
| `config.security_change` | `config.manage` | defined, not wired yet |
| `tenant.suspend` / `tenant.unsuspend` | `tenants.manage` | `POST /customers/{id}/suspend`, `/unsuspend` |
| `tenant.archive` / `tenant.unarchive` | `tenants.manage` | `POST /customers/{id}/archive`, `/unarchive` |
| `support.access` | requested with `support.request`, approved with `support.approve` | `POST /customers/{id}/support-access` ([support-access.md](support-access.md)) |

**Not critical:**

- **Arming the kill switch** stays one click for every role: no code, no reason, no approval.
- **Disabling or enabling a customer** on Admin → Users is unchanged. Suspending or archiving
  one (Admin → Customers) is critical, and Users → Enable refuses while either holds.
- **Switching any module off** is unchanged.

**The flow:**

1. **Step-up.** The request carries:
   - a reason (3–200 characters, `422 reason_required`);
   - the acting admin's current authenticator code (`403 step_up_required` when missing).

   The code is checked exactly like the "reset two-factor by another admin" flow:
   - accepted once (replay protection);
   - 5 tries per 5 minutes;
   - a wrong code is audited as `auth.totp_failed` and answered with `401 invalid_totp`.
2. **Who could approve.** Eligible approvers are active admins with two-factor whose role holds
   the action's permission. The requester and, for actions about an account, that account are
   never counted.
3. **Two-person rule.** If anyone else is eligible, the request is stored as `pending` and the
   API answers **`202 {"pending": true, "approval": {...}}`**.
   - The requester cannot approve it (`403 self_approval_forbidden`), but may reject (withdraw)
     it.
   - The account it is about cannot approve it (`403 subject_cannot_approve`).
   - A second eligible admin approves or rejects it with their own current code.
   - The same action on the same target cannot be requested twice while one is pending
     (`409 approval_pending`).
4. **Sole approver.** If the requester is the only eligible approver (the single-admin case
   today), the request is approved by them at once with the fresh code from step 1. It is
   recorded with `sole_approver: true` (audit `approval.approved` with `self: true`), and the
   action runs in the same call.

   This needs the requester to hold the action's approve permission. For `support.access` that
   is `support.approve`, while requesting needs only `support.request`: a requester who cannot
   approve, with nobody else to do it, gets `409 no_approver_available`.
5. **Expiry.** A pending approval expires 24 hours after the request. Approving it then answers
   `409 approval_expired`, and it shows as `expired`.
6. **Execution.** An approved action runs through its registered executor, which re-checks
   every rule of the action, because the state may have changed while it waited:
   - never yourself;
   - never the last active admin;
   - never the last active super admin.

   On success the approval becomes `executed`. On a refusal the approval stays `approved`, the
   refusal is audited as `approval.execution_failed` with its code, and the action must be
   requested again.

**Table `admin_approvals`** (migration 0031, RLS: admin and system contexts only). Columns:

- `id`, `action`, `target`, `payload`;
- `reason` (NOT NULL);
- `requested_by`, `requested_at`;
- `status`: `pending`, `approved`, `rejected`, `expired` or `executed`;
- `decided_by`, `decided_at`;
- `expires_at`: the request time plus 24 hours.

**Audit.** Every transition is also written to the append-only audit log:

- `approval.requested`, `approval.approved`, `approval.rejected`, `approval.expired`,
  `approval.executed`, `approval.execution_failed`;
- plus the action's own row (`user.admin_role_changed`, `user.disabled`, `user.enabled`,
  `user.two_factor_reset`, `active.unkill`, `module.toggle` + `module.active_enabled`). These
  carry the approval id, the approver and `sole_approver`.

**Endpoints:**

- `GET /admin/approvals?status=`;
- `POST /admin/approvals`: request a wired critical action directly, with `action`, `target`,
  `payload`, `reason`, `code`;
- `POST /admin/approvals/{id}/approve`, `POST /admin/approvals/{id}/reject`, with `code`;
- `GET /admin/me`: the signed-in admin's role, permissions and the critical actions. The web
  uses it to hide what the role does not allow.

## Database guard

The 0025 trigger now also covers `users.admin_role`. It changes only in an admin or system
context, or from a maintenance connection that is not the application role. A non-privileged
INSERT must leave it `NULL`. A CHECK keeps `admin_role` to the eight values, and only on rows
with `role = 'admin'`.

## Web

On **Admin → Users**:

- each admin's console role is shown;
- a super admin sees a role selector, which asks for a reason and their code;
- the **Approvals** list (with `approvals.view`) approves or rejects with a code;
- disabling, enabling and resetting an admin ask for the code;
- controls the role does not allow are hidden. The API refuses them anyway.

**Elsewhere:**

- The kill switch asks for a reason and the code only when releasing.
- Switching an `active_*` module on asks for them too.

## Known limits

- **Customer-facing endpoints still use `users.role` for the RLS context.** An admin of any
  console role who calls a customer endpoint runs in the admin RLS context, as before. The
  console permissions apply to `/api/v1/admin/*`.
- **Security-relevant platform settings** (`config.security_change`) are defined as critical
  but not wired yet. Settings changes still need `config.manage` and are audited with before and
  after values.
