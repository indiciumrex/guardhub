"""Retire the exposed_env module: merged into exposed_files (check-ids.json "retired_into").

exposed_files now probes the secret files (.env variants, the .git directory, AWS credentials)
itself, with the same finding keys and the same fingerprints, so the module row of exposed_env
is switched off and renamed to say where its tests went; exposed_files takes over its switch
(on wherever exposed_env was on: already the case in production). The row is kept, never deleted: past
scans and findings name it, and the API ignores a retired check whatever its row says.

EXPAND-ONLY: the previous release reads the row as an ordinary switched-off module.

Revision ID: 0066
Revises: 0065
Create Date: 2026-12-29
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0066"
down_revision = "0065"
branch_labels = None
depends_on = None

# (key, name after the merge, name before it)
RETIRED = (
    "exposed_env",
    "Exposed secrets & repository files (merged into exposed_files)",
    "Exposed secrets & repository files",
)
INTO = (
    "exposed_files",
    "Forgotten and secret files (.env, .git, cloud credentials, database dumps, source backups, archives, .DS_Store, source maps, default pages)",
    "Forgotten files (database dumps, source backups, archives, .DS_Store, source maps, default pages)",
)


def upgrade() -> None:
    bind = op.get_bind()
    # Hand-over first: where exposed_env ran, exposed_files must run too, or its secret-file tests
    # would stop with it (a fresh database never switched exposed_files on). Production already
    # runs both, so there this changes nothing; it never switches on anything that was not covered.
    bind.execute(
        sa.text(
            "UPDATE modules SET enabled_global = true WHERE key = :into AND enabled_global = false "
            "AND EXISTS (SELECT 1 FROM modules WHERE key = :key AND enabled_global = true)"
        ),
        {"into": INTO[0], "key": RETIRED[0]},
    )
    bind.execute(
        sa.text(
            "UPDATE modules SET enabled_global = false, name = :name WHERE key = :key"
        ),
        {"key": RETIRED[0], "name": RETIRED[1]},
    )
    bind.execute(
        sa.text("UPDATE modules SET name = :name WHERE key = :key"),
        {"key": INTO[0], "name": INTO[1]},
    )


def downgrade() -> None:
    # Names only: a downgrade never switches a module on by itself (an operator decides).
    bind = op.get_bind()
    for key, merged, before in (RETIRED, INTO):
        bind.execute(
            sa.text(
                "UPDATE modules SET name = :before WHERE key = :key AND name = :merged"
            ),
            {"key": key, "before": before, "merged": merged},
        )
