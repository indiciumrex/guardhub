"""Admin RBAC: console roles, permissions and approvals (docs/admin/rbac.md).

- users.admin_role: the console role of an admin (super_admin, system_admin, security_admin,
  module_manager, scan_operator, support, finance, analyst). NULL for customers; an admin with
  NULL has no console permission (deny by default). users.role stays 'admin' for every console
  user, so RLS (app_is_privileged) is unchanged. Every existing admin becomes super_admin.
- The 0025 guard now also covers admin_role: it changes only in an admin or system context (or
  from a maintenance connection that is not the application role), and a non-privileged INSERT
  must leave it NULL.
- admin_approvals: requests for critical console actions (a reason is required) and their
  decisions: pending, approved, rejected, expired, executed. Admin/system only (RLS). Every
  transition is also written to the append-only audit log.

EXPAND-ONLY: a new nullable column, a new table and a replaced trigger function. The previous
release ignores the column and the table.

Revision ID: 0031
Revises: 0030
Create Date: 2026-11-29
"""

from __future__ import annotations

import os
import re

from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None

ROLES = (
    "super_admin",
    "system_admin",
    "security_admin",
    "module_manager",
    "scan_operator",
    "support",
    "finance",
    "analyst",
)


def _app_role() -> str:
    role = os.environ.get("GUARDHUB_APP_DB_USER", "guardhub_app")
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise SystemExit("GUARDHUB_APP_DB_USER must be a plain lowercase identifier")
    return role


def _guard(role: str, *, with_admin_role: bool) -> str:
    """The users guard of migration 0025, optionally also covering admin_role."""
    insert_extra = " OR NEW.admin_role IS NOT NULL" if with_admin_role else ""
    update_extra = "\n               OR NEW.admin_role IS DISTINCT FROM OLD.admin_role" if with_admin_role else ""
    return f"""CREATE OR REPLACE FUNCTION users_guard_privileged_columns() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF app_is_privileged() OR current_user <> '{role}' THEN
                RETURN NEW;
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.role <> 'user' OR NEW.disabled_at IS NOT NULL OR NEW.disabled_by IS NOT NULL{insert_extra} THEN
                    RAISE EXCEPTION 'users: only a plain customer may be created here'
                        USING ERRCODE = '42501';
                END IF;
            ELSIF NEW.role IS DISTINCT FROM OLD.role
               OR NEW.disabled_at IS DISTINCT FROM OLD.disabled_at
               OR NEW.disabled_by IS DISTINCT FROM OLD.disabled_by{update_extra} THEN
                RAISE EXCEPTION 'users: role and disabled state change only in an admin or system context'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END
        $$"""


_ROLE_LIST = ", ".join(f"'{r}'" for r in ROLES)

UPGRADE = [
    "ALTER TABLE users ADD COLUMN admin_role text",
    f"""ALTER TABLE users ADD CONSTRAINT users_admin_role_check
        CHECK (admin_role IS NULL OR (admin_role IN ({_ROLE_LIST}) AND role = 'admin'))""",
    "UPDATE users SET admin_role = 'super_admin' WHERE role = 'admin'",
    """CREATE TABLE admin_approvals (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        action text NOT NULL CHECK (action ~ '^[a-z_]+\\.[a-z_]+$' AND length(action) <= 64),
        target text NOT NULL CHECK (length(target) <= 256),
        payload jsonb NOT NULL DEFAULT '{}'::jsonb,
        reason text NOT NULL CHECK (length(btrim(reason)) >= 3 AND length(reason) <= 200),
        requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
        requested_at timestamptz NOT NULL DEFAULT now(),
        status text NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'executed')),
        decided_by uuid REFERENCES users(id) ON DELETE SET NULL,
        decided_at timestamptz,
        expires_at timestamptz NOT NULL DEFAULT now() + interval '24 hours',
        CHECK (expires_at <= requested_at + interval '24 hours 1 minute'),
        CHECK ((status = 'pending') = (decided_at IS NULL))
    )""",
    "CREATE INDEX admin_approvals_status_idx ON admin_approvals (status, requested_at DESC)",
    "ALTER TABLE admin_approvals ENABLE ROW LEVEL SECURITY",
    """CREATE POLICY admin_approvals_admin ON admin_approvals FOR ALL
       USING (app_is_privileged()) WITH CHECK (app_is_privileged())""",
]

DOWNGRADE = [
    "DROP TABLE IF EXISTS admin_approvals",
    "ALTER TABLE users DROP CONSTRAINT IF EXISTS users_admin_role_check",
    "ALTER TABLE users DROP COLUMN IF EXISTS admin_role",
]


def upgrade() -> None:
    role = _app_role()
    for stmt in UPGRADE:
        op.execute(stmt)
    op.execute(_guard(role, with_admin_role=True))
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON admin_approvals TO {role}")


def downgrade() -> None:
    op.execute(_guard(_app_role(), with_admin_role=False))  # back to the 0025 guard
    for stmt in DOWNGRADE:
        op.execute(stmt)
