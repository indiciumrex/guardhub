"""Let evidence rows hold the repository kinds.

`repo_file` and `dependency` have been in the finding contract (packages/shared/finding.schema.json)
since repository scanning, but the evidence table's CHECK from 0001 was never widened: storing the
first repository finding failed, and the whole scan result with it.

EXPAND-ONLY: the previous release writes a subset of these kinds.

Revision ID: 0056
Revises: 0055
Create Date: 2026-12-19
"""

from __future__ import annotations

from alembic import op

revision = "0056"
down_revision = "0055"
branch_labels = None
depends_on = None

OLD = "('http_response', 'http_header', 'tls_handshake', 'dns_record')"
NEW = "('http_response', 'http_header', 'tls_handshake', 'dns_record', 'repo_file', 'dependency')"


def _check(kinds: str) -> str:
    return (
        "ALTER TABLE evidence DROP CONSTRAINT evidence_kind_check, "
        f"ADD CONSTRAINT evidence_kind_check CHECK (kind IN {kinds})"
    )


def upgrade() -> None:
    op.execute(_check(NEW))


def downgrade() -> None:
    # the old CHECK cannot hold these rows; their findings stay
    op.execute("DELETE FROM evidence WHERE kind IN ('repo_file', 'dependency')")
    op.execute(_check(OLD))
