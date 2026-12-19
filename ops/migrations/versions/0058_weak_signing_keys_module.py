"""Register the weak_signing_keys module (session cookies and JWTs signed with a published key),
DISABLED until its measured scorecard meets the gate, on the starter plan.

Starter plan, like every passive module outside the free core.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0058
Revises: 0057
Create Date: 2026-12-19
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0058"
down_revision = "0057"
branch_labels = None
depends_on = None

MODULE = ("weak_signing_keys", "Sign-in cookies signed with a known key", "exposure", "starter")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
