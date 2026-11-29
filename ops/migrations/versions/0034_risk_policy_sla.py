"""Risk engine, policy engine and SLA (docs/admin/risk-policy-sla.md).

- projects.asset_criticality: how much the asset matters (low, medium, high, critical; default
  medium), one input of the admin's priority score. It may change only in an admin or system
  context (`app_is_privileged()`), or from a maintenance connection that is not the application
  role, like the users guard of 0025/0031: a customer session can create a project only with the
  default and can never change it. Customers never see it.
- risk_settings: the admin's overrides of the policy rules ('policy') and the SLA days per band
  ('sla'). No row = the defaults in code (guardhub_api/risk/policy.py, sla.py). Values are
  validated by the API against a fixed vocabulary; nothing in them is ever evaluated as code.
  Admin/system only (RLS). Every change is audited (policy.updated, sla.updated).

No column for the accepted-risk expiry: the acceptance time is finding_triage.updated_at, and
the expiry (days) is a policy rule, so changing it applies to every accepted risk at once.

EXPAND-ONLY: a column with a default and a new table; the previous release ignores both.

NOTE: written in parallel with another 0033; the lead re-chains down_revision at merge time.

Revision ID: 0034
Revises: 0032
Create Date: 2026-11-30
"""

from __future__ import annotations

import os
import re

from alembic import op

revision = "0034"
down_revision = "0032"
branch_labels = None
depends_on = None

CRITICALITIES = ("low", "medium", "high", "critical")


def _app_role() -> str:
    role = os.environ.get("GUARDHUB_APP_DB_USER", "guardhub_app")
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise SystemExit("GUARDHUB_APP_DB_USER must be a plain lowercase identifier")
    return role


_LIST = ", ".join(f"'{c}'" for c in CRITICALITIES)

UPGRADE = [
    f"""ALTER TABLE projects ADD COLUMN asset_criticality text NOT NULL DEFAULT 'medium'
        CONSTRAINT projects_asset_criticality_check CHECK (asset_criticality IN ({_LIST}))""",
    """CREATE TABLE risk_settings (
        key text PRIMARY KEY CHECK (key IN ('policy', 'sla')),
        value jsonb NOT NULL CHECK (octet_length(value::text) <= 32768),
        updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
        updated_at timestamptz NOT NULL DEFAULT now()
    )""",
    "ALTER TABLE risk_settings ENABLE ROW LEVEL SECURITY",
    """CREATE POLICY risk_settings_admin ON risk_settings FOR ALL
       USING (app_is_privileged()) WITH CHECK (app_is_privileged())""",
]

DOWNGRADE = [
    "DROP TRIGGER IF EXISTS projects_guard_asset_criticality ON projects",
    "DROP FUNCTION IF EXISTS projects_guard_asset_criticality()",
    "DROP TABLE IF EXISTS risk_settings",
    "ALTER TABLE projects DROP COLUMN IF EXISTS asset_criticality",
]


def _guard(role: str) -> str:
    return f"""CREATE FUNCTION projects_guard_asset_criticality() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF app_is_privileged() OR current_user <> '{role}' THEN
                RETURN NEW;
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.asset_criticality <> 'medium' THEN
                    RAISE EXCEPTION 'projects: asset criticality is set only in an admin or system context'
                        USING ERRCODE = '42501';
                END IF;
            ELSIF NEW.asset_criticality IS DISTINCT FROM OLD.asset_criticality THEN
                RAISE EXCEPTION 'projects: asset criticality changes only in an admin or system context'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END
        $$"""


def upgrade() -> None:
    role = _app_role()
    for stmt in UPGRADE:
        op.execute(stmt)
    op.execute(_guard(role))
    op.execute(
        """CREATE TRIGGER projects_guard_asset_criticality
        BEFORE INSERT OR UPDATE ON projects
        FOR EACH ROW EXECUTE FUNCTION projects_guard_asset_criticality()"""
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON risk_settings TO {role}")


def downgrade() -> None:
    for stmt in DOWNGRADE:
        op.execute(stmt)
