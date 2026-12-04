"""Scan coverage for active scans: `scans.active_coverage` (docs/customer/scan-pdf-report.md).

An active scan's crawl reach — pages crawled, injection points tested, requests sent, and which
active checks ran — stored as JSON so the report can show how thorough the scan was. Null for every
passive and repository scan (they do not crawl), and for active scans done before this column.

EXPAND-ONLY: a new nullable column; existing rows and the previous release are unaffected (the
previous release never reads or writes it).

Revision ID: 0036
Revises: 0034
Create Date: 2026-12-04
"""

from __future__ import annotations

from alembic import op

revision = "0036"
down_revision = "0034"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE scans ADD COLUMN active_coverage JSONB")


def downgrade() -> None:
    op.execute("ALTER TABLE scans DROP COLUMN active_coverage")
