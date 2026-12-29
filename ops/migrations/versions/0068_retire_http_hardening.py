"""Retire http_hardening: merged into header_quality (check-ids.json "retired_into"); header_quality is free.

header_quality now runs http_hardening's CORS, CSP-effectiveness, framing and referrer tests
itself, with the same finding keys and the same fingerprints, so the http_hardening row is switched
off and renamed to say where its tests went. The row is kept, never deleted: past scans and findings
name it, and the API ignores a retired check whatever its row says. header_quality takes over its
switch (on wherever http_hardening was on: already the case in production).

Plan (founder decision 2026-12-29): header_quality moves to the free plan, so free users keep the
CORS and framing tests they had with http_hardening. Paid plans differ by depth elsewhere, active
tests, scan frequency and site count, never by hiding critical exposures.

EXPAND-ONLY: the previous release reads the row as an ordinary switched-off module.

Revision ID: 0068
Revises: 0067
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0068"
down_revision = "0067"
branch_labels = None
depends_on = None

RETIRED = "http_hardening"
INTO = "header_quality"
RETIRED_NAMES = (
    "Browser policies (CORS, CSP quality, framing, referrer) (merged into header_quality)",
    "Browser policies (CORS, CSP quality, framing, referrer)",
)
INTO_NAMES = (
    "Browser-policy header quality (CSP depth, CORS, framing, referrer, Permissions-Policy, COOP, caching)",
    "Browser-policy header quality (CSP, Permissions-Policy, COOP, caching)",
)


def upgrade() -> None:
    bind = op.get_bind()
    # hand-over first: where http_hardening ran, header_quality must run too (production: no change)
    bind.execute(
        sa.text(
            "UPDATE modules SET enabled_global = true WHERE key = :into AND enabled_global = false "
            "AND EXISTS (SELECT 1 FROM modules WHERE key = :retired AND enabled_global = true)"
        ),
        {"into": INTO, "retired": RETIRED},
    )
    bind.execute(
        sa.text("UPDATE modules SET enabled_global = false, name = :name WHERE key = :key"),
        {"key": RETIRED, "name": RETIRED_NAMES[0]},
    )
    bind.execute(
        sa.text("UPDATE modules SET name = :name, min_plan = 'free' WHERE key = :key"),
        {"key": INTO, "name": INTO_NAMES[0]},
    )


def downgrade() -> None:
    # Names and header_quality's plan only: a downgrade never switches a module on by itself.
    bind = op.get_bind()
    for key, (merged, before) in ((RETIRED, RETIRED_NAMES), (INTO, INTO_NAMES)):
        bind.execute(
            sa.text("UPDATE modules SET name = :before WHERE key = :key AND name = :merged"),
            {"key": key, "before": before, "merged": merged},
        )
    bind.execute(
        sa.text("UPDATE modules SET min_plan = 'starter' WHERE key = :key AND min_plan = 'free'"),
        {"key": INTO},
    )
