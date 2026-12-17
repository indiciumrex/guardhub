"""Register the graphql_exposure module (GraphQL endpoints that reveal their schema: open
introspection, field suggestions, an in-browser IDE), DISABLED until its measured scorecard meets
the gate, on the starter plan.

A passive module of its own: it owns graphql_introspection_enabled, which active_graphql reported
before (check-ids.json "owner"). The exposure is a misconfiguration readable with one read-only GET,
so it belongs to the passive suite; active_graphql keeps the confirmed-exploitable findings. Both
are switched off here, so nobody loses or doubles coverage when the surface moves.

Starter plan, like every passive module outside the free core.

EXPAND-ONLY: the previous release ignores the new module row.

Revision ID: 0052
Revises: 0051
Create Date: 2026-12-17
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0052"
down_revision = "0051"
branch_labels = None
depends_on = None

MODULE = ("graphql_exposure", "GraphQL endpoints that reveal their schema", "exposure", "starter")


def upgrade() -> None:
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
