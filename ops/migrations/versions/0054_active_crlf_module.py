"""Register the active_crlf module (CRLF / HTTP response header injection), DISABLED (ADR-0008, Gate M).

The header-injection active check joins the other active modules in the registry, switched off, on
the pro plan like every active module. As with every active module, the admin enable is refused
until the module has a measured scorecard that meets Gate M, and the scanner refuses active jobs
unless SCANNER_ACTIVE_ENABLED=true. This only adds a disabled row.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0054
Revises: 0053
Create Date: 2026-12-18
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0054"
down_revision = "0053"
branch_labels = None
depends_on = None

MODULE = ("active_crlf", "CRLF / header injection (active test)", "active", "pro")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
