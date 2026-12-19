"""Register the cms_exposure module (what WordPress and Joomla sites tell anyone who asks),
DISABLED until its measured scorecard meets the gate, on the starter plan.

Starter plan, like every passive module outside the free core.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0059
Revises: 0058
Create Date: 2026-12-19
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0059"
down_revision = "0058"
branch_labels = None
depends_on = None

MODULE = ("cms_exposure", "WordPress and Joomla details open to everyone", "exposure", "starter")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
