"""Move js_secrets to the free plan.

Credentials shipped to every visitor's browser are an exposed secret, and exposed secrets are
never a paid extra (0046's FREE_CORE rule). The module's enabled_global is unchanged, and so is
the observe boundary: js_secrets still needs a verified site.

EXPAND-ONLY: the previous release reads min_plan as it always has.

Revision ID: 0048
Revises: 0047
Create Date: 2026-12-13
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0048"
down_revision = "0047"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.get_bind().execute(sa.text("UPDATE modules SET min_plan = 'free' WHERE key = 'js_secrets'"))


def downgrade() -> None:
    op.get_bind().execute(sa.text("UPDATE modules SET min_plan = 'starter' WHERE key = 'js_secrets'"))
