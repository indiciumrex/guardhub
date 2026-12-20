"""Register the third_party_scripts module (scripts the home page loads from a domain nobody owns any more),
DISABLED until its measured scorecard meets the gate, on the starter plan.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0065
Revises: 0064
Create Date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0065"
down_revision = "0064"
branch_labels = None
depends_on = None

MODULE = ("third_party_scripts", "Scripts from abandoned domains", "exposure", "starter")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
