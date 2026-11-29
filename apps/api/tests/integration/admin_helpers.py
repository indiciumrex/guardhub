"""Helpers for critical console actions in integration tests (docs/admin/rbac.md): an admin's own
authenticator code, and a second admin who approves a pending request."""

from __future__ import annotations

import uuid

import httpx
import pyotp
from sqlalchemy import select

from guardhub_api.common.redis import get_redis
from guardhub_api.config import get_settings
from guardhub_api.db.models import User
from guardhub_api.db.session import DbContext, db_session

from .conftest import new_client
from .test_active import make_admin


async def admin_secret(email: str) -> tuple[uuid.UUID, str]:
    """The admin's id and TOTP secret, read the way the API does (the test client never saw it)."""
    async with db_session(DbContext.system()) as session:
        user = (await session.execute(select(User).where(User.email == email))).scalar_one()
    secret = get_settings().keyring.decrypt(user.totp_secret or "", associated_data=str(user.id).encode())
    return user.id, secret


async def fresh_code(email: str) -> str:
    """A current code for this admin. Each code is accepted once (replay protection), so the test
    forgets the last accepted step first: real people simply wait for the next code."""
    user_id, secret = await admin_secret(email)
    await get_redis().delete(f"gh:totp:last:{user_id}")
    return pyotp.TOTP(secret).now()


async def approve_as_second_admin(approval_id: str, ip: str = "198.51.100.250") -> httpx.Response:
    async with new_client(ip) as approver:
        email = await make_admin(approver)  # a super admin, so it holds every approve permission
        return await approver.post(
            f"/api/v1/admin/approvals/{approval_id}/approve", json={"code": await fresh_code(email)}
        )


async def settle(response: httpx.Response) -> httpx.Response:
    """A critical action answers 200 (sole approver) or 202 (pending): approve a pending one with
    a second admin. Returns the response that carried out the action."""
    if response.status_code != 202:
        return response
    body = response.json()
    assert body["pending"] is True and body["approval"]["status"] == "pending", body
    decided = await approve_as_second_admin(body["approval"]["id"])
    assert decided.status_code == 200, decided.text
    assert decided.json()["status"] == "executed"
    return decided
