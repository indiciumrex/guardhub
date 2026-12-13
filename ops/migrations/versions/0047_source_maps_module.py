"""Register the source_maps module (exposed JavaScript source maps that embed original source),
DISABLED until its measured scorecard meets the gate, on the free plan.

A module of its own: it owns source_map_exposed, which exposed_files reported before. While
source_maps is switched off, exposed_files keeps reporting it (no coverage gap); once both run in
a scan, the scanner reports it once, by source_maps (apps/scanner/internal/checks/ownership.go).
Free plan: source maps were part of the free passive core through exposed_files, so nobody loses
coverage when the surface moves.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0047
Revises: 0046
Create Date: 2026-12-13
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0047"
down_revision = "0046"
branch_labels = None
depends_on = None

MODULE = ("source_maps", "Exposed JavaScript source maps", "exposure", "free")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
