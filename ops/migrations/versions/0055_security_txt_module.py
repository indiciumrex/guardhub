"""Register the security_txt module (the RFC 9116 security contact file: missing, at the old
address, without a contact, without a valid expiry date, expired), DISABLED until its measured
scorecard meets the gate, on the starter plan.

Starter plan, like every passive module outside the free core.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0055
Revises: 0054
Create Date: 2026-12-19
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0055"
down_revision = "0054"
branch_labels = None
depends_on = None

MODULE = ("security_txt", "Security contact file (security.txt)", "exposure", "starter")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
