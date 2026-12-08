"""iyzico subscriptions: the catalogue's reference codes and each tenant's subscription state.

- iyzico_catalog: the product and pricing plans created in iyzico (per environment, sandbox or
  live), with the reference codes iyzico returned. Prices are recorded as created; a plan is
  changed by its reference code. Admin/system only (RLS).
- iyzico_subscriptions: one row per checkout a tenant started, bound to the tenant (user_id). The
  state (iyzico_status, billing_status) is written only from a server-to-server re-fetch of
  iyzico (callback, webhook trigger, reconcile job), never from a notification body. A tenant may
  read its own rows; only an admin/system context may write (RLS WITH CHECK).
  `test` marks sandbox end-to-end rows: they never change a plan.

EXPAND-ONLY: new tables; the previous release ignores them.

Revision ID: 0045
Revises: 0044
Create Date: 2026-12-09
"""

from __future__ import annotations

import os
import re

from alembic import op

revision = "0045"
down_revision = "0044"
branch_labels = None
depends_on = None

IYZICO_STATUSES = "'INITIALIZED', 'ACTIVE', 'PENDING', 'UNPAID', 'UPGRADED', 'CANCELED', 'EXPIRED', 'FAILED'"
BILLING_STATUSES = "'checkout', 'active', 'pending', 'past_due', 'upgraded', 'canceled', 'expired', 'failed'"


def _app_role() -> str:
    role = os.environ.get("GUARDHUB_APP_DB_USER", "guardhub_app")
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise SystemExit("GUARDHUB_APP_DB_USER must be a plain lowercase identifier")
    return role


def upgrade() -> None:
    role = _app_role()
    for stmt in (
        """CREATE TABLE iyzico_catalog (
            environment text NOT NULL CHECK (environment IN ('sandbox', 'live')),
            kind text NOT NULL CHECK (kind IN ('product', 'plan')),
            key text NOT NULL CHECK (key IN ('guardhub', 'starter', 'pro')),
            reference_code text NOT NULL UNIQUE CHECK (reference_code ~ '^[A-Za-z0-9-]{8,64}$'),
            product_reference_code text CHECK (product_reference_code ~ '^[A-Za-z0-9-]{8,64}$'),
            name text NOT NULL CHECK (length(name) <= 100),
            price numeric(12, 2) CHECK (price IS NULL OR price > 0),
            currency text CHECK (currency IS NULL OR currency IN ('TRY', 'USD', 'EUR')),
            payment_interval text CHECK (payment_interval IS NULL
                OR payment_interval IN ('DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY')),
            interval_count integer CHECK (interval_count IS NULL OR interval_count BETWEEN 1 AND 12),
            guardhub_plan text CHECK (guardhub_plan IS NULL OR guardhub_plan IN ('pro', 'agency')),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (environment, kind, key),
            CHECK ((kind = 'product') = (key = 'guardhub'))
        )""",
        "ALTER TABLE iyzico_catalog ENABLE ROW LEVEL SECURITY",
        """CREATE POLICY iyzico_catalog_privileged ON iyzico_catalog
           USING (app_is_privileged()) WITH CHECK (app_is_privileged())""",
        f"GRANT SELECT, INSERT, UPDATE ON iyzico_catalog TO {role}",
        f"""CREATE TABLE iyzico_subscriptions (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            environment text NOT NULL CHECK (environment IN ('sandbox', 'live')),
            plan_key text NOT NULL CHECK (plan_key IN ('starter', 'pro')),
            pricing_plan_reference_code text NOT NULL
                CHECK (pricing_plan_reference_code ~ '^[A-Za-z0-9-]{{8,64}}$'),
            checkout_token text UNIQUE CHECK (checkout_token ~ '^[A-Za-z0-9-]{{8,64}}$'),
            subscription_reference_code text UNIQUE
                CHECK (subscription_reference_code ~ '^[A-Za-z0-9-]{{8,64}}$'),
            customer_reference_code text CHECK (customer_reference_code ~ '^[A-Za-z0-9-]{{8,64}}$'),
            iyzico_status text NOT NULL DEFAULT 'INITIALIZED' CHECK (iyzico_status IN ({IYZICO_STATUSES})),
            billing_status text NOT NULL DEFAULT 'checkout' CHECK (billing_status IN ({BILLING_STATUSES})),
            test boolean NOT NULL DEFAULT false,
            sync_requested_at timestamptz,
            last_synced_at timestamptz,
            last_error_code text CHECK (length(last_error_code) <= 64),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        )""",
        "CREATE INDEX iyzico_subscriptions_user ON iyzico_subscriptions (user_id)",
        """CREATE INDEX iyzico_subscriptions_open ON iyzico_subscriptions (billing_status)
           WHERE billing_status IN ('checkout', 'active', 'pending', 'past_due')""",
        "ALTER TABLE iyzico_subscriptions ENABLE ROW LEVEL SECURITY",
        # a tenant reads its own rows; writes only in an admin/system context
        """CREATE POLICY iyzico_subscriptions_access ON iyzico_subscriptions
           USING (user_id = app_user_id() OR app_is_privileged())
           WITH CHECK (app_is_privileged())""",
        f"GRANT SELECT, INSERT, UPDATE ON iyzico_subscriptions TO {role}",
    ):
        op.execute(stmt)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS iyzico_subscriptions")
    op.execute("DROP TABLE IF EXISTS iyzico_catalog")
