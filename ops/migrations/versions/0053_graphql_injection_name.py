"""Rename the active_graphql module to what it now tests: GraphQL injection.

active_graphql no longer reports open introspection (the passive graphql_exposure module owns that
finding, migration 0052); it tests read-only GraphQL query arguments for SQL injection, by GET and,
where an endpoint refuses GET, by the narrow GraphQL POST lane (ADR-0008 §4). Only the display name
changes: the key, the plan and the switch (enabled_global, still off) are left as they are.

EXPAND-ONLY: the previous release reads the same row.

Revision ID: 0053
Revises: 0052
Create Date: 2026-12-18
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0053"
down_revision = "0052"
branch_labels = None
depends_on = None

KEY = "active_graphql"
NEW, OLD = "GraphQL injection (active test)", "GraphQL introspection (active test)"


def upgrade() -> None:
    op.get_bind().execute(
        sa.text("UPDATE modules SET name = :name WHERE key = :key"),
        {"name": NEW, "key": KEY},
    )


def downgrade() -> None:
    op.get_bind().execute(
        sa.text("UPDATE modules SET name = :name WHERE key = :key"),
        {"name": OLD, "key": KEY},
    )
