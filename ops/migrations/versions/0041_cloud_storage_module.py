"""Register the cloud_storage module (anonymous listing on a bucket the site references),
DISABLED. It stays off until the founder approves its scope (ADR pending: it is the first passive
check that contacts a host other than the verified origin - the referenced bucket's provider).

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0041
Revises: 0040
Create Date: 2026-12-05
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None

MODULE = ("cloud_storage", "Cloud storage buckets the site references that anyone can list", "exposure")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global) "
        "VALUES (:key, :name, :category, false) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
