"""Register the oidc_config module (what a site's own OpenID Connect / OAuth server publishes),
DISABLED until its measured scorecard meets the gate, on the starter plan.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0062
Revises: 0061
Create Date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0062"
down_revision = "0061"
branch_labels = None
depends_on = None

MODULE = ("oidc_config", "Login server settings (OpenID Connect)", "exposure", "starter")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
