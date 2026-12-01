"""Ops alert kind `oob_unreachable` (CD gate E-oob, docs/admin/alerts.md).

When the CD gate finds the OOB collaborator unreachable it switches `active_ssrf` off and opens
this alert (guardhub_api.ops.oob_guard). It is an event alert: no row in ops_alert_rules (no
threshold to measure), so the evaluator never resolves it on its own and the previous release,
which only walks the rule rows, never touches it.

EXPAND-ONLY: the kind CHECK on ops_alerts only gains a value; existing rows and the previous
release are unaffected.

Numbered 0035 because open PRs use 0033 and 0034; until they merge it revises 0032 directly.
Whichever lands later must re-point its down_revision so the chain stays linear.

Revision ID: 0035
Revises: 0032
Create Date: 2026-11-30
"""

from __future__ import annotations

from alembic import op

revision = "0035"
down_revision = "0032"
branch_labels = None
depends_on = None

OLD = "('critical_finding', 'scan_failures', 'worker_offline', 'api_errors')"
NEW = "('critical_finding', 'scan_failures', 'worker_offline', 'api_errors', 'oob_unreachable')"


def _check(kinds: str) -> str:
    return (
        "ALTER TABLE ops_alerts DROP CONSTRAINT ops_alerts_kind_check, "
        f"ADD CONSTRAINT ops_alerts_kind_check CHECK (kind IN {kinds})"
    )


def upgrade() -> None:
    op.execute(_check(NEW))


def downgrade() -> None:
    # alerts are a record (the app role may not delete them): only the system owner can do this
    op.execute("DELETE FROM ops_alerts WHERE kind = 'oob_unreachable'")
    op.execute(_check(OLD))
