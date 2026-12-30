"""Retire default_creds and compute_console: merged into open_admin (check-ids.json "retired_into").

open_admin now runs both probe lists itself, first and from a reserved share of the scan budget,
with the same finding keys and the same fingerprints, so the two module rows are switched off and
renamed to say where their tests went. The rows are kept, never deleted: past scans and findings
name them, and the API ignores a retired check whatever its row says. open_admin takes over their
switch (on wherever either was on: already the case in production). Its plan stays as it is.

EXPAND-ONLY: the previous release reads the rows as ordinary switched-off modules.

Revision ID: 0067
Revises: 0066
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0067"
down_revision = "0066"
branch_labels = None
depends_on = None

INTO = "open_admin"
# (key, name after the merge, name before it)
RETIRED = (
    (
        "default_creds",
        "Default credentials & installers (merged into open_admin)",
        "Default credentials & installers",
    ),
    (
        "compute_console",
        "Compute consoles reachable from the internet (Jupyter) (merged into open_admin)",
        "Compute consoles reachable from the internet (Jupyter)",
    ),
)
INTO_NAMES = (
    "Open admin, debug and compute consoles, installers and default-login products",
    "Open admin & debug endpoints",
)


def upgrade() -> None:
    bind = op.get_bind()
    keys = [k for k, _, _ in RETIRED]
    # hand-over first: where a merged check ran, open_admin must run too (production: no change)
    bind.execute(
        sa.text(
            "UPDATE modules SET enabled_global = true WHERE key = :into AND enabled_global = false "
            "AND EXISTS (SELECT 1 FROM modules WHERE key IN (:a, :b) AND enabled_global = true)"
        ),
        {"into": INTO, "a": keys[0], "b": keys[1]},
    )
    for key, name, _ in RETIRED:
        bind.execute(
            sa.text(
                "UPDATE modules SET enabled_global = false, name = :name WHERE key = :key"
            ),
            {"key": key, "name": name},
        )
    bind.execute(
        sa.text("UPDATE modules SET name = :name WHERE key = :key"),
        {"key": INTO, "name": INTO_NAMES[0]},
    )


def downgrade() -> None:
    # Names only: a downgrade never switches a module on by itself (an operator decides).
    bind = op.get_bind()
    for key, merged, before in (*RETIRED, (INTO, *INTO_NAMES)):
        bind.execute(
            sa.text(
                "UPDATE modules SET name = :before WHERE key = :key AND name = :merged"
            ),
            {"key": key, "before": before, "merged": merged},
        )
