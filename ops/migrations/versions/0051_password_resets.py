"""password_resets: one-time password reset links (self-service "forgot password" and admin-sent).

- token_hash: the keyed hash of the link's token (`ghpw_` + 32 random bytes); the token itself is
  never stored. Unique.
- expires_at: 30 minutes after created_at (the CHECK allows a little slack, never more).
- used_at: set once, when the password is reset with it (single use). revoked_at: a newer link
  for the same account, or a completed reset, ends the earlier pending ones.
- requested_by: NULL for a self-service request, else the admin who sent it.
- ip_hash: the keyed hash of the requesting client's IP (never the IP).

RLS: admin/system only, like customer_invites (0032). The public routes use the system context.

EXPAND-ONLY: a new table; the previous release ignores it.

Revision ID: 0051
Revises: 0050
Create Date: 2026-12-14
"""

from __future__ import annotations

import os
import re

from alembic import op

revision = "0051"
down_revision = "0050"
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
        """CREATE TABLE password_resets (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            token_hash text NOT NULL UNIQUE CHECK (length(token_hash) = 64),
            created_at timestamptz NOT NULL DEFAULT now(),
            expires_at timestamptz NOT NULL,
            used_at timestamptz,
            revoked_at timestamptz,
            requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
            ip_hash text CHECK (ip_hash IS NULL OR length(ip_hash) <= 64),
            CHECK (expires_at <= created_at + interval '31 minutes')
        )""",
        "CREATE INDEX password_resets_user_idx ON password_resets (user_id)",
        "ALTER TABLE password_resets ENABLE ROW LEVEL SECURITY",
        """CREATE POLICY password_resets_admin ON password_resets FOR ALL
           USING (app_is_privileged()) WITH CHECK (app_is_privileged())""",
        f"GRANT SELECT, INSERT, UPDATE ON password_resets TO {role}",
    ):
        op.execute(stmt)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS password_resets")
