"""Operator commands for iyzico subscriptions. Every command that calls iyzico refuses anything
but the sandbox. Run in the serving api container (the only service on billing-egress's network):

  python -m guardhub_api.billing.iyzico_ops catalog          # create product + plans once, store refs
  python -m guardhub_api.billing.iyzico_ops test-tenant      # the synthetic sandbox test tenant
  python -m guardhub_api.billing.iyzico_ops test-checkout --plan starter   # JSON with the form
  python -m guardhub_api.billing.iyzico_ops sync --id <uuid> # re-fetch one row now
  python -m guardhub_api.billing.iyzico_ops reconcile        # one reconcile pass now
  python -m guardhub_api.billing.iyzico_ops cancel-test --id <uuid>   # cancel a sandbox test row
  python -m guardhub_api.billing.iyzico_ops show             # catalogue + rows (no e-mails)

Output never contains a key. The test tenant and test customer are synthetic (example.com /
guardhub.invalid addresses, a checksum-valid synthetic identity number); no real person's data
is used.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import sys
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from guardhub_api.auth.security import hash_password
from guardhub_api.billing import iyzico_subscriptions as subs
from guardhub_api.billing.checkout import BuyerDetails, iyzico_customer
from guardhub_api.billing.iyzico import IyzicoClient
from guardhub_api.common import audit
from guardhub_api.db.models import IyzicoCatalog, IyzicoSubscription, User
from guardhub_api.db.session import DbContext, db_session

TEST_TENANT_EMAIL = "iyzico-sandbox-e2e@guardhub.invalid"


def _sandbox() -> IyzicoClient:
    client = IyzicoClient.from_settings()
    if not client.is_sandbox:
        raise SystemExit("refusing: iyzico operator commands run against the sandbox only")
    return client


def test_customer(tag: str) -> dict[str, Any]:
    """A synthetic buyer, built through the customer checkout's own validation and mapping
    (billing/checkout.py), so the sandbox test exercises the same iyzico request. The identity
    number is a checksum-valid synthetic one, not a real person's."""
    buyer = BuyerDetails(
        first_name="Sandbox",
        last_name="Test",
        identity_number="10000000146",
        phone="+905350000000",
        address="Sandbox test address, not a real person",
        city="Istanbul",
        zip_code="34000",
    )
    return iyzico_customer(buyer, f"sandbox-e2e+{tag}@example.com")


async def test_tenant() -> uuid.UUID:
    """A disabled, synthetic tenant that only holds sandbox test subscriptions."""
    async with db_session(DbContext.system()) as session:
        user = (await session.execute(select(User).where(User.email == TEST_TENANT_EMAIL))).scalar()
        if user is None:
            user = User(
                email=TEST_TENANT_EMAIL,
                password_hash=await hash_password(secrets.token_urlsafe(32)),  # never known: no login
                display_name="iyzico sandbox e2e (test)",
                disabled_at=datetime.now(UTC),
            )
            session.add(user)
            await session.flush()
            await audit.record(
                session,
                actor="system:billing:iyzico",
                action="billing.iyzico_test_tenant_created",
                target=str(user.id),
                metadata={"purpose": "sandbox end-to-end test"},
            )
        return user.id


def _row(r: IyzicoSubscription) -> dict[str, Any]:
    return {
        "id": str(r.id),
        "plan": r.plan_key,
        "environment": r.environment,
        "test": r.test,
        "subscription_reference_code": r.subscription_reference_code,
        "iyzico_status": r.iyzico_status,
        "billing_status": r.billing_status,
        "last_error_code": r.last_error_code,
        "last_synced_at": r.last_synced_at.isoformat() if r.last_synced_at else None,
    }


async def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="iyzico_ops")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("catalog")
    sub.add_parser("test-tenant")
    tc = sub.add_parser("test-checkout")
    tc.add_argument("--plan", choices=[p.key for p in subs.PLANS], required=True)
    for name in ("sync", "cancel-test"):
        sub.add_parser(name).add_argument("--id", type=uuid.UUID, required=True)
    sub.add_parser("reconcile")
    sub.add_parser("show")
    args = ap.parse_args(argv)

    if args.cmd == "catalog":
        rows = await subs.ensure_catalog(_sandbox())
        out: Any = [
            {"kind": r.kind, "key": r.key, "name": r.name, "reference_code": r.reference_code,
             "price": str(r.price) if r.price is not None else None, "currency": r.currency,
             "interval": r.payment_interval, "guardhub_plan": r.guardhub_plan}
            for r in rows
        ]  # fmt: skip
    elif args.cmd == "test-tenant":
        out = {"tenant_id": str(await test_tenant())}
    elif args.cmd == "test-checkout":
        client = _sandbox()
        tenant = await test_tenant()
        started = await subs.start_test_checkout(
            client, tenant, args.plan, test_customer(uuid.uuid4().hex[:10])
        )
        out = {
            "id": str(started.subscription_id),
            "token": started.token,  # a one-time sandbox form token, needed to open the form
            "token_expire_time": started.token_expire_time,
            "checkout_form_content": started.checkout_form_content,
        }
    elif args.cmd == "sync":
        row = await subs.sync_subscription(_sandbox(), args.id)
        out = _row(row) if row else {"error": "not found"}
    elif args.cmd == "reconcile":
        out = {"synced": await subs.reconcile_once(_sandbox())}
    elif args.cmd == "cancel-test":
        client = _sandbox()
        async with db_session(DbContext.system()) as session:
            row = await session.get(IyzicoSubscription, args.id)
        if row is None or not row.test or not row.subscription_reference_code:
            raise SystemExit("only a sandbox test row with a subscription can be cancelled here")
        res = await client.cancel_subscription(row.subscription_reference_code)
        synced = await subs.sync_subscription(client, args.id)
        out = {
            "cancel": res.data.get("status"),
            "error_code": res.error_code,
            **(_row(synced) if synced else {}),
        }
    else:  # show
        async with db_session(DbContext.system()) as session:
            cat = (await session.execute(select(IyzicoCatalog))).scalars().all()
            subs_rows = (
                (await session.execute(select(IyzicoSubscription).order_by(IyzicoSubscription.created_at)))
                .scalars()
                .all()
            )
        out = {
            "catalog": [
                {"env": c.environment, "key": c.key, "reference_code": c.reference_code} for c in cat
            ],
            "subscriptions": [_row(r) for r in subs_rows],
        }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(asyncio.run(main(sys.argv[1:])))
