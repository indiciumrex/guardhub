"""Plan entitlements: plans free / starter / pro / internal_full, plan -> modules and frequency.

- Plan keys follow the sold catalogue (iyzico: Başlangıç = starter, Pro = pro): the former
  'pro' becomes 'starter' and the former 'agency' becomes 'pro', in billing_plans, subscriptions,
  modules.min_plan and iyzico_catalog.guardhub_plan. 'internal_full' (rank 3, never public) is
  added for the founder's own accounts: every module, generous limits.
- billing_plans.scan_frequencies: the monitoring schedules a plan allows (every plan starts with weekly and daily, today's behaviour; admins narrow it).
- Module tiers (modules.min_plan): free keeps the passive core; every other passive and repository
  check needs starter; active checks need pro (also enforced in code, billing/entitlements.py, so a
  future active module can never fall to a lower plan). A plan only narrows what runs: it never
  opens a safety gate (ownership verification, active-testing locks, customer go-live, consent).
- Tenant isolation is unchanged: subscriptions keep their RLS policy and the guard trigger (plan
  changes only in an admin or system context).

EXPAND-ONLY: the CHECK constraints also accept the retired key 'agency', so the previous release
(rolled back or still serving during the switch) keeps working; a later release narrows them.
No customer subscription exists yet, so the rename moves no customer between tiers.

Revision ID: 0046
Revises: 0045
Create Date: 2026-12-09
"""

from __future__ import annotations

from alembic import op

revision = "0046"
down_revision = "0045"
branch_labels = None
depends_on = None

KEYS = "'free', 'starter', 'pro', 'internal_full', 'agency'"  # 'agency': retired (expand-only)
OLD_KEYS = "'free', 'pro', 'agency'"
FREE_CORE = (  # the MVP passive set: exposed secrets are never a paid extra
    "exposed_env",
    "open_admin",
    "security_headers",
    "http_hardening",
    "tls_cert",
    "tls_config",
    "dns_email",
    "info_leak",
    "exposed_files",
)
_core = ", ".join(f"'{k}'" for k in FREE_CORE)


def _rename(table: str, column: str) -> list[str]:
    # pro -> starter first, then agency -> pro (the order keeps the two tiers apart)
    return [
        f"UPDATE {table} SET {column} = 'starter' WHERE {column} = 'pro'",
        f"UPDATE {table} SET {column} = 'pro' WHERE {column} = 'agency'",
    ]


def _unrename(table: str, column: str) -> list[str]:
    return [
        f"UPDATE {table} SET {column} = 'agency' WHERE {column} IN ('pro', 'internal_full')",
        f"UPDATE {table} SET {column} = 'pro' WHERE {column} = 'starter'",
    ]


def upgrade() -> None:
    for stmt in (
        "ALTER TABLE billing_plans DROP CONSTRAINT IF EXISTS billing_plans_key_check",
        "ALTER TABLE subscriptions DROP CONSTRAINT IF EXISTS subscriptions_plan_check",
        "ALTER TABLE modules DROP CONSTRAINT IF EXISTS modules_min_plan_check",
        "ALTER TABLE iyzico_catalog DROP CONSTRAINT IF EXISTS iyzico_catalog_guardhub_plan_check",
        *_rename("billing_plans", "key"),
        *_rename("subscriptions", "plan"),
        *_rename("modules", "min_plan"),
        *_rename("iyzico_catalog", "guardhub_plan"),
        f"ALTER TABLE billing_plans ADD CONSTRAINT billing_plans_key_check CHECK (key IN ({KEYS}))",
        f"ALTER TABLE subscriptions ADD CONSTRAINT subscriptions_plan_check CHECK (plan IN ({KEYS}))",
        f"ALTER TABLE modules ADD CONSTRAINT modules_min_plan_check CHECK (min_plan IN ({KEYS}))",
        "ALTER TABLE iyzico_catalog ADD CONSTRAINT iyzico_catalog_guardhub_plan_check"
        " CHECK (guardhub_plan IS NULL OR guardhub_plan IN ('starter', 'pro', 'agency'))",
        """ALTER TABLE billing_plans ADD COLUMN scan_frequencies text[] NOT NULL
           DEFAULT ARRAY['weekly', 'daily']::text[]
           CHECK (cardinality(scan_frequencies) >= 1 AND scan_frequencies <@ ARRAY['weekly', 'daily']::text[])""",
        """INSERT INTO billing_plans
             (key, rank, max_sites, scans_per_day, concurrent_scans, trial_days, public, scan_frequencies)
           VALUES ('internal_full', 3, 1000, 10000, 25, 0, false, ARRAY['weekly', 'daily']::text[])
           ON CONFLICT (key) DO NOTHING""",
        # module tiers: passive core free, other passive/repo starter, active pro
        "ALTER TABLE modules ALTER COLUMN min_plan SET DEFAULT 'starter'",
        "UPDATE modules SET min_plan = 'pro' WHERE category = 'active'",
        f"UPDATE modules SET min_plan = 'starter' WHERE category <> 'active' AND key NOT IN ({_core})",
        f"UPDATE modules SET min_plan = 'free' WHERE key IN ({_core})",
    ):
        op.execute(stmt)


def downgrade() -> None:
    for stmt in (
        "ALTER TABLE billing_plans DROP CONSTRAINT IF EXISTS billing_plans_key_check",
        "ALTER TABLE subscriptions DROP CONSTRAINT IF EXISTS subscriptions_plan_check",
        "ALTER TABLE modules DROP CONSTRAINT IF EXISTS modules_min_plan_check",
        "ALTER TABLE iyzico_catalog DROP CONSTRAINT IF EXISTS iyzico_catalog_guardhub_plan_check",
        "DELETE FROM billing_plans WHERE key = 'internal_full'",
        "ALTER TABLE billing_plans DROP COLUMN IF EXISTS scan_frequencies",
        *_unrename("billing_plans", "key"),
        *_unrename("subscriptions", "plan"),
        *_unrename("iyzico_catalog", "guardhub_plan"),
        "UPDATE modules SET min_plan = 'free'",
        "ALTER TABLE modules ALTER COLUMN min_plan SET DEFAULT 'free'",
        f"ALTER TABLE billing_plans ADD CONSTRAINT billing_plans_key_check CHECK (key IN ({OLD_KEYS}))",
        f"ALTER TABLE subscriptions ADD CONSTRAINT subscriptions_plan_check CHECK (plan IN ({OLD_KEYS}))",
        f"ALTER TABLE modules ADD CONSTRAINT modules_min_plan_check CHECK (min_plan IN ({OLD_KEYS}))",
        "ALTER TABLE iyzico_catalog ADD CONSTRAINT iyzico_catalog_guardhub_plan_check"
        " CHECK (guardhub_plan IS NULL OR guardhub_plan IN ('pro', 'agency'))",
    ):
        op.execute(stmt)
