"""scan_usage_debits: manual scans that still count toward the daily limit after their site is removed.

Removing a site deletes its scans (and so its reports) for real. The daily manual-scan limit is
counted from the scans table, so without a record of them, removing and re-adding a site would
reset the limit. On removal, every manual scan of that site from the last 24 hours leaves one row
here (its original time). The limit counts scans plus these rows. Nothing else is kept: no target,
no result.

RLS: a tenant reads and inserts only its own rows; no tenant can update or delete them.

EXPAND-ONLY: a new table; the previous release ignores it.

Revision ID: 0049
Revises: 0048
Create Date: 2026-12-14
"""

from __future__ import annotations

import os
import re

from alembic import op

revision = "0049"
down_revision = "0048"
branch_labels = None
depends_on = None


def _app_role() -> str:
    role = os.environ.get("GUARDHUB_APP_DB_USER", "guardhub_app")
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise SystemExit("GUARDHUB_APP_DB_USER must be a plain lowercase identifier")
    return role


def upgrade() -> None:
    role = _app_role()
    for stmt in (
        """CREATE TABLE scan_usage_debits (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            scan_created_at timestamptz NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        )""",
        "CREATE INDEX scan_usage_debits_user_time ON scan_usage_debits (user_id, scan_created_at)",
        "ALTER TABLE scan_usage_debits ENABLE ROW LEVEL SECURITY",
        """CREATE POLICY scan_usage_debits_access ON scan_usage_debits
           USING (user_id = app_user_id() OR app_is_privileged())
           WITH CHECK (user_id = app_user_id() OR app_role() = 'system')""",
        f"GRANT SELECT, INSERT ON scan_usage_debits TO {role}",
    ):
        op.execute(stmt)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS scan_usage_debits")
