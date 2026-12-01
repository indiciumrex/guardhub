"""Support access (docs/admin/support-access.md): time-limited, reasoned, approved, audited,
read-only access by one support admin to one customer's scan content, enforced by RLS.

- support_grants: one request for support access to one customer (tenant). A reason (10-500
  characters), the scope (only 'read' exists), a duration (15-240 minutes) and the critical-action
  approval it went through (admin_approvals, migration 0031). approved_at / starts_at /
  expires_at are set together when the approval is executed. Admin and system contexts read it;
  only the system context writes it (the service in admin/support.py).
- A new RLS context `support` (db/session.py): app.role = 'support', app.user_id = the support
  admin, app.support_grant = the grant id. It is NOT privileged: app_is_privileged() stays
  ('admin', 'system').
- app_support_tenant(): the tenant of the grant in app.support_grant, but ONLY while that grant is
  approved, not revoked, inside [starts_at, expires_at), and requested by app_user_id() (another
  admin holding the id gets nothing). SECURITY DEFINER (it reads support_grants, which the
  support context cannot), STABLE, search_path pinned.
- Scan content (projects, target_verifications, scans, findings, evidence) gets a permissive
  SELECT policy for the support context, scoped to app_support_tenant(), and RESTRICTIVE policies
  that (a) keep a support context to that tenant's rows only and (b) refuse every INSERT, UPDATE
  and DELETE in a support context, whatever any other policy says.

EXPAND-ONLY: a new table, new functions and new policies. Existing policies are untouched (the
restrictive ones only bind app.role = 'support', which the previous release never sets).

Revision ID: 0033
Revises: 0035
Create Date: 2026-11-30
"""

from __future__ import annotations

import os
import re

from alembic import op

revision = "0033"
down_revision = "0035"  # after 0035 (oob_unreachable alert), which reached prod first
branch_labels = None
depends_on = None


def _app_role() -> str:
    role = os.environ.get("GUARDHUB_APP_DB_USER", "guardhub_app")
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise SystemExit("GUARDHUB_APP_DB_USER must be a plain lowercase identifier")
    return role


# table -> the condition "this row belongs to the support grant's tenant"
_OWNED: dict[str, str] = {
    "projects": "projects.user_id = app_support_tenant()",
    "target_verifications": "target_verifications.user_id = app_support_tenant()",
    "scans": "scans.user_id = app_support_tenant()",
    "findings": """EXISTS (SELECT 1 FROM scans s
                    WHERE s.id = findings.scan_id AND s.user_id = app_support_tenant())""",
    "evidence": """EXISTS (SELECT 1 FROM findings f JOIN scans s ON s.id = f.scan_id
                    WHERE f.id = evidence.finding_id AND s.user_id = app_support_tenant())""",
}


_SUFFIXES = ("support_read", "support_scope", "support_no_insert", "support_no_update", "support_no_delete")


def _support_policies() -> list[str]:
    out: list[str] = []
    for table, owned in _OWNED.items():
        out += [
            # the only way a support context reads anything here
            f"""CREATE POLICY {table}_support_read ON {table} AS PERMISSIVE FOR SELECT
                USING (app_role() = 'support' AND {owned})""",
            # ...and never anything else (e.g. rows of the admin's own account via app_user_id())
            f"""CREATE POLICY {table}_support_scope ON {table} AS RESTRICTIVE FOR SELECT
                USING (app_role() <> 'support' OR {owned})""",
            # a support context never writes, whatever another policy's WITH CHECK allows
            f"""CREATE POLICY {table}_support_no_insert ON {table} AS RESTRICTIVE FOR INSERT
                WITH CHECK (app_role() <> 'support')""",
            f"""CREATE POLICY {table}_support_no_update ON {table} AS RESTRICTIVE FOR UPDATE
                USING (app_role() <> 'support') WITH CHECK (app_role() <> 'support')""",
            f"""CREATE POLICY {table}_support_no_delete ON {table} AS RESTRICTIVE FOR DELETE
                USING (app_role() <> 'support')""",
        ]
    return out


UPGRADE = [
    """CREATE TABLE support_grants (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
        reason text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
        scope text NOT NULL DEFAULT 'read' CHECK (scope IN ('read')),
        duration_minutes integer NOT NULL CHECK (duration_minutes BETWEEN 15 AND 240),
        approval_id uuid UNIQUE REFERENCES admin_approvals(id) ON DELETE SET NULL,
        approved_by uuid REFERENCES users(id) ON DELETE SET NULL,
        approved_at timestamptz,
        starts_at timestamptz,
        expires_at timestamptz,
        revoked_at timestamptz,
        revoked_by uuid REFERENCES users(id) ON DELETE SET NULL,
        expiry_recorded_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((approved_at IS NULL) = (starts_at IS NULL)),
        CHECK ((starts_at IS NULL) = (expires_at IS NULL)),
        CHECK (expires_at IS NULL OR expires_at - starts_at <= make_interval(mins => duration_minutes))
    )""",
    "CREATE INDEX support_grants_tenant_idx ON support_grants (tenant_id, created_at DESC)",
    "CREATE INDEX support_grants_live_idx ON support_grants (expires_at) WHERE revoked_at IS NULL",
    "ALTER TABLE support_grants ENABLE ROW LEVEL SECURITY",
    """CREATE POLICY support_grants_read ON support_grants FOR SELECT
       USING (app_is_privileged())""",
    """CREATE POLICY support_grants_write ON support_grants FOR ALL
       USING (app_role() = 'system') WITH CHECK (app_role() = 'system')""",
    # ---- the support context ----
    """CREATE FUNCTION app_support_grant() RETURNS uuid LANGUAGE sql STABLE AS
       $$ SELECT CASE WHEN s ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                      THEN s::uuid END
          FROM (SELECT current_setting('app.support_grant', true) AS s) v $$""",
    """CREATE FUNCTION app_support_tenant() RETURNS uuid
       LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
       $$ SELECT g.tenant_id FROM public.support_grants g
          WHERE public.app_role() = 'support'
            AND g.id = public.app_support_grant()
            AND g.requested_by = public.app_user_id()
            AND g.scope = 'read'
            AND g.approved_at IS NOT NULL
            AND g.revoked_at IS NULL
            AND g.starts_at <= now() AND now() < g.expires_at $$""",
    "REVOKE ALL ON FUNCTION app_support_tenant() FROM PUBLIC",
    # app_is_privileged() is deliberately unchanged: ('admin', 'system'), never 'support'.
    *_support_policies(),
]


def upgrade() -> None:
    role = _app_role()
    for stmt in UPGRADE:
        op.execute(stmt)
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON support_grants TO {role}")
    op.execute(f"GRANT EXECUTE ON FUNCTION app_support_tenant() TO {role}")


def downgrade() -> None:
    for table in _OWNED:
        for suffix in _SUFFIXES:
            op.execute(f"DROP POLICY IF EXISTS {table}_{suffix} ON {table}")
    op.execute("DROP FUNCTION IF EXISTS app_support_tenant()")
    op.execute("DROP FUNCTION IF EXISTS app_support_grant()")
    op.execute("DROP TABLE IF EXISTS support_grants")
