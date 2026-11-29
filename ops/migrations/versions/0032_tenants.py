"""Customer (tenant) management (docs/admin/tenants.md).

A tenant is one customer account (users.role = 'user'); GuardHub has no organisation table.

- tenant_profiles: admin-only facts about a customer: company, an internal note (never shown to
  the customer), suspension (reason required) and archive state. `holds_disable` records that
  the suspension or archive set users.disabled_at (so lifting it restores sign-in, but never
  undoes a plain "disable" an admin set before). Admin/system only (RLS).
- tenant_module_overrides: a module switched off (or on, within the accuracy gate and never for
  an active_* module: enforced in code) for one customer. Admin/system only.
- tenant_limits: per-customer overrides of the plan limits that exist in code (sites, manual
  scans per day, concurrent scans); NULL keeps the plan's value. Admin/system only.
- customer_invites: the one-time set-password link of an invited or directly created customer
  (`ghc_` + 32 random bytes; only the keyed hash, 72 h). Admin/system only.
- customer_exports: a data export's metadata (status, size, times); the customer reads their
  own rows, admins read every row, only the system context writes.
- customer_export_files: the export's JSON bundle. Readable ONLY by the customer it belongs to
  (user context, own id) and by the system context that writes and purges it: an admin context
  can never read it, not even by accident.

EXPAND-ONLY: new tables. The previous release ignores them.

Revision ID: 0032
Revises: 0031
Create Date: 2026-11-30
"""

from __future__ import annotations

import os
import re

from alembic import op

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None


def _app_role() -> str:
    role = os.environ.get("GUARDHUB_APP_DB_USER", "guardhub_app")
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise SystemExit("GUARDHUB_APP_DB_USER must be a plain lowercase identifier")
    return role


UPGRADE = [
    """CREATE TABLE tenant_profiles (
        user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        company text CHECK (company IS NULL OR length(company) <= 120),
        admin_note text CHECK (admin_note IS NULL OR length(admin_note) <= 2000),
        suspended_at timestamptz,
        suspended_by uuid REFERENCES users(id) ON DELETE SET NULL,
        suspended_reason text CHECK (suspended_reason IS NULL OR length(suspended_reason) <= 200),
        archived_at timestamptz,
        archived_by uuid REFERENCES users(id) ON DELETE SET NULL,
        archived_reason text CHECK (archived_reason IS NULL OR length(archived_reason) <= 200),
        holds_disable boolean NOT NULL DEFAULT false,
        updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
        updated_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((suspended_at IS NULL) = (suspended_reason IS NULL)),
        CHECK ((archived_at IS NULL) = (archived_reason IS NULL))
    )""",
    "ALTER TABLE tenant_profiles ENABLE ROW LEVEL SECURITY",
    """CREATE POLICY tenant_profiles_admin ON tenant_profiles FOR ALL
       USING (app_is_privileged()) WITH CHECK (app_is_privileged())""",
    """CREATE TABLE tenant_module_overrides (
        user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        module_key text NOT NULL REFERENCES modules(key) ON DELETE CASCADE,
        enabled boolean NOT NULL,
        set_by uuid REFERENCES users(id) ON DELETE SET NULL,
        set_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (user_id, module_key),
        CHECK (NOT (enabled AND module_key LIKE 'active\\_%'))
    )""",
    "ALTER TABLE tenant_module_overrides ENABLE ROW LEVEL SECURITY",
    """CREATE POLICY tenant_module_overrides_admin ON tenant_module_overrides FOR ALL
       USING (app_is_privileged()) WITH CHECK (app_is_privileged())""",
    """CREATE TABLE tenant_limits (
        user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        max_sites integer CHECK (max_sites IS NULL OR max_sites BETWEEN 0 AND 1000),
        scans_per_day integer CHECK (scans_per_day IS NULL OR scans_per_day BETWEEN 0 AND 10000),
        concurrent_scans integer CHECK (concurrent_scans IS NULL OR concurrent_scans BETWEEN 0 AND 100),
        set_by uuid REFERENCES users(id) ON DELETE SET NULL,
        set_at timestamptz NOT NULL DEFAULT now()
    )""",
    "ALTER TABLE tenant_limits ENABLE ROW LEVEL SECURITY",
    """CREATE POLICY tenant_limits_admin ON tenant_limits FOR ALL
       USING (app_is_privileged()) WITH CHECK (app_is_privileged())""",
    """CREATE TABLE customer_invites (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        email text NOT NULL CHECK (email = lower(email) AND length(email) <= 254),
        mode text NOT NULL CHECK (mode IN ('invite', 'direct')),
        user_id uuid REFERENCES users(id) ON DELETE CASCADE,
        token_hash text NOT NULL UNIQUE CHECK (length(token_hash) = 64),
        invited_by uuid REFERENCES users(id) ON DELETE SET NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz NOT NULL,
        accepted_at timestamptz,
        revoked_at timestamptz,
        CHECK (expires_at <= created_at + interval '73 hours'),
        CHECK ((mode = 'direct') = (user_id IS NOT NULL) OR accepted_at IS NOT NULL)
    )""",
    "CREATE INDEX customer_invites_user_idx ON customer_invites (user_id)",
    "ALTER TABLE customer_invites ENABLE ROW LEVEL SECURITY",
    """CREATE POLICY customer_invites_admin ON customer_invites FOR ALL
       USING (app_is_privileged()) WITH CHECK (app_is_privileged())""",
    """CREATE TABLE customer_exports (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        requested_by text NOT NULL CHECK (requested_by IN ('self', 'admin')),
        requested_by_id uuid REFERENCES users(id) ON DELETE SET NULL,
        status text NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'ready', 'failed', 'expired')),
        created_at timestamptz NOT NULL DEFAULT now(),
        finished_at timestamptz,
        expires_at timestamptz NOT NULL,
        size_bytes bigint,
        error text CHECK (error IS NULL OR length(error) <= 64),
        CHECK (expires_at <= created_at + interval '7 days 1 hour')
    )""",
    "CREATE INDEX customer_exports_user_idx ON customer_exports (user_id, created_at DESC)",
    "ALTER TABLE customer_exports ENABLE ROW LEVEL SECURITY",
    """CREATE POLICY customer_exports_read ON customer_exports FOR SELECT
       USING (user_id = app_user_id() OR app_is_privileged())""",
    """CREATE POLICY customer_exports_write ON customer_exports FOR ALL
       USING (app_role() = 'system') WITH CHECK (app_role() = 'system')""",
    """CREATE TABLE customer_export_files (
        export_id uuid PRIMARY KEY REFERENCES customer_exports(id) ON DELETE CASCADE,
        user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        content text NOT NULL
    )""",
    "ALTER TABLE customer_export_files ENABLE ROW LEVEL SECURITY",
    """CREATE POLICY customer_export_files_owner ON customer_export_files FOR SELECT
       USING ((app_role() = 'user' AND user_id = app_user_id()) OR app_role() = 'system')""",
    """CREATE POLICY customer_export_files_system ON customer_export_files FOR ALL
       USING (app_role() = 'system') WITH CHECK (app_role() = 'system')""",
]

DOWNGRADE = [
    "DROP TABLE IF EXISTS customer_export_files",
    "DROP TABLE IF EXISTS customer_exports",
    "DROP TABLE IF EXISTS customer_invites",
    "DROP TABLE IF EXISTS tenant_limits",
    "DROP TABLE IF EXISTS tenant_module_overrides",
    "DROP TABLE IF EXISTS tenant_profiles",
]


def upgrade() -> None:
    role = _app_role()
    for stmt in UPGRADE:
        op.execute(stmt)
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON tenant_profiles, customer_invites TO {role}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON customer_exports TO {role}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON tenant_limits TO {role}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_module_overrides TO {role}")
    op.execute(f"GRANT SELECT, INSERT, DELETE ON customer_export_files TO {role}")


def downgrade() -> None:
    for stmt in DOWNGRADE:
        op.execute(stmt)
