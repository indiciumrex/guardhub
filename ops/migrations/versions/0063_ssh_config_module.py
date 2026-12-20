"""Register the ssh_config module (what the SSH server on the site's own host offers before a login),
DISABLED until its measured scorecard meets the gate, on the starter plan.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0063
Revises: 0062
Create Date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0063"
down_revision = "0062"
branch_labels = None
depends_on = None

MODULE = ("ssh_config", "SSH server settings", "exposure", "starter")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
