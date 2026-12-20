"""Register the exposed_services module (Redis, MongoDB, Elasticsearch/OpenSearch, Memcached or the
Docker API answering anyone on the site's host), DISABLED until its measured scorecard meets the
gate, on the starter plan; and let evidence rows hold its kind, `service_banner`.

Starter plan, like every passive module outside the free core.

EXPAND-ONLY: the previous release ignores the new module row and writes a subset of the kinds.

Revision ID: 0057
Revises: 0056
Create Date: 2026-12-19
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0057"
down_revision = "0056"
branch_labels = None
depends_on = None

MODULE = ("exposed_services", "Databases and Docker open to the internet", "exposure", "starter")
OLD = "('http_response', 'http_header', 'tls_handshake', 'dns_record', 'repo_file', 'dependency')"
NEW = (
    "('http_response', 'http_header', 'tls_handshake', 'dns_record', 'repo_file', 'dependency', "
    "'service_banner')"
)


def _check(kinds: str) -> str:
    return (
        "ALTER TABLE evidence DROP CONSTRAINT evidence_kind_check, "
        f"ADD CONSTRAINT evidence_kind_check CHECK (kind IN {kinds})"
    )


def upgrade() -> None:
    op.execute(_check(NEW))
    insert = sa.text(
        "INSERT INTO modules (key, name, category, enabled_global, min_plan) "
        "VALUES (:key, :name, :category, false, :min_plan) ON CONFLICT (key) DO NOTHING"
    )
    key, name, category, min_plan = MODULE
    op.get_bind().execute(insert, {"key": key, "name": name, "category": category, "min_plan": min_plan})


def downgrade() -> None:
    op.get_bind().execute(sa.text("DELETE FROM modules WHERE key = :key"), {"key": MODULE[0]})
    # the old CHECK cannot hold these rows; their findings stay
    op.execute("DELETE FROM evidence WHERE kind = 'service_banner'")
    op.execute(_check(OLD))
