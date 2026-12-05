"""Register the active_ssti module (server-side template injection), DISABLED (ADR-0008, Gate M).

The template-injection active check joins the other active modules in the registry, switched off.
As with every active module, the admin enable is refused until the module has a measured scorecard
that meets Gate M, and the scanner refuses active jobs unless SCANNER_ACTIVE_ENABLED=true. This
only adds a disabled row.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0039
Revises: 0038
Create Date: 2026-12-05
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0039"
down_revision = "0038"
branch_labels = None
depends_on = None

MODULE = ("active_ssti", "Server-side template injection (active test)", "active")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global) "
        "VALUES (:key, :name, :category, false) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
