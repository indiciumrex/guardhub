"""Register the frontend_sca module (vulnerable libraries inside a site's JavaScript bundles),
DISABLED until its measured scorecard meets the gate, on the starter plan.

A module of its own: it owns vulnerable_js_library, which js_libraries reported before. While
frontend_sca is switched off, js_libraries keeps reporting it (no coverage gap); once both run in
a scan, the scanner reports each library once, by frontend_sca
(apps/scanner/internal/checks/ownership.go). Starter plan, the same as js_libraries, so nobody
loses coverage when the surface moves.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0049
Revises: 0048
Create Date: 2026-12-13
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0049"
down_revision = "0048"
branch_labels = None
depends_on = None

MODULE = ("frontend_sca", "Vulnerable libraries in JavaScript bundles", "hardening", "starter")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
