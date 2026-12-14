"""The buyer's billing details and KVKK consent for the iyzico checkout.

- billing_profiles: what iyzico requires of a buyer (name, Turkish identity number, phone,
  billing address), one row per tenant, sealed with the application keyring (AES-GCM, the
  tenant id as associated data) in a single column: the database never holds them in clear.
  RLS: a tenant reads and writes only its own row; admin/system may read.
- kvkk_consents: what a buyer accepted before paying: the KVKK notice's version and SHA-256 (the
  active_consents pattern). Insert-only for tenants: nobody can rewrite an acceptance.
- iyzico_subscriptions.kvkk_consent_id: the acceptance a checkout was started under (NULL only
  for operator sandbox test rows).

EXPAND-ONLY: new tables and a nullable column; the previous release ignores them.

Revision ID: 0050
Revises: 0049
Create Date: 2026-12-14
"""

from __future__ import annotations

import os
import re

from alembic import op

revision = "0050"
down_revision = "0049"
branch_labels = None
depends_on = None


def _app_role() -> str:
    role = os.environ.get("GUARDHUB_APP_DB_USER", "guardhub_app")
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise SystemExit("GUARDHUB_APP_DB_USER must be a plain lowercase identifier")
    return role


def upgrade() -> None:
    role = _app_role()
    for stmt in (
        """CREATE TABLE billing_profiles (
            user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            details_enc text NOT NULL CHECK (length(details_enc) <= 8192),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        )""",
        "ALTER TABLE billing_profiles ENABLE ROW LEVEL SECURITY",
        """CREATE POLICY billing_profiles_access ON billing_profiles
           USING (user_id = app_user_id() OR app_is_privileged())
           WITH CHECK (user_id = app_user_id() OR app_role() = 'system')""",
        f"GRANT SELECT, INSERT, UPDATE ON billing_profiles TO {role}",
        """CREATE TABLE kvkk_consents (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid REFERENCES users(id) ON DELETE SET NULL,
            consent_version text NOT NULL CHECK (length(consent_version) <= 40),
            consent_sha256 text NOT NULL CHECK (consent_sha256 ~ '^[0-9a-f]{64}$'),
            locale text NOT NULL CHECK (locale IN ('en', 'tr')),
            accepted_at timestamptz NOT NULL DEFAULT now()
        )""",
        "CREATE INDEX kvkk_consents_user ON kvkk_consents (user_id)",
        "ALTER TABLE kvkk_consents ENABLE ROW LEVEL SECURITY",
        """CREATE POLICY kvkk_consents_access ON kvkk_consents
           USING (user_id = app_user_id() OR app_is_privileged())
           WITH CHECK (user_id = app_user_id() OR app_role() = 'system')""",
        f"GRANT SELECT, INSERT ON kvkk_consents TO {role}",
        "ALTER TABLE iyzico_subscriptions ADD COLUMN kvkk_consent_id uuid REFERENCES kvkk_consents(id)",
    ):
        op.execute(stmt)


def downgrade() -> None:
    op.execute("ALTER TABLE iyzico_subscriptions DROP COLUMN IF EXISTS kvkk_consent_id")
    op.execute("DROP TABLE IF EXISTS kvkk_consents")
    op.execute("DROP TABLE IF EXISTS billing_profiles")
