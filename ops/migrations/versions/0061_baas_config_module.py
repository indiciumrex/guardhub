"""Register the baas_config module (Supabase admin keys in the code a site sends to browsers),
DISABLED until its measured scorecard meets the gate, on the free plan.

Free plan: credentials in browser code are part of the free core, like js_secrets (0048).

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0061
Revises: 0060
Create Date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0061"
down_revision = "0060"
branch_labels = None
depends_on = None

MODULE = ("baas_config", "Supabase admin keys in website code", "exposure", "free")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
