"""Register the compute_console module (internet-reachable compute consoles, first product
Jupyter), DISABLED until it has a scorecard that meets the gate.

A passive check of its own: an open Jupyter API (anyone can start a kernel and run code) and a
reachable Jupyter login page. Registered switched off like every new module; the admin enable is
refused until its measured scorecard meets the gate.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0040
Revises: 0039
Create Date: 2026-12-05
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None

MODULE = ("compute_console", "Compute consoles reachable from the internet (Jupyter)", "exposure")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global) "
        "VALUES (:key, :name, :category, false) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
