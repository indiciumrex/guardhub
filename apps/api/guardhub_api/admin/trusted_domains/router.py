"""Trusted-domain HTTP routes (docs/architecture.md §8.5).

Every route answers 404 to anyone who is not an admin with a full MFA session, including
signed-out visitors and admins who haven't finished 2FA, so the feature isn't discoverable.
The role is re-read from the database on every request, and each route needs its console
permission (auth/rbac.py `require(..., hidden=True)`).
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, status

from guardhub_api.admin.trusted_domains import service
from guardhub_api.admin.trusted_domains.schemas import AddTrustedDomainRequest, TrustedDomainView
from guardhub_api.auth import rbac
from guardhub_api.common.redis import get_redis
from guardhub_api.scans.schemas import ScanSummary

router = APIRouter(prefix="/admin/trusted-domains", tags=["admin"])


@router.get("")
async def list_domains(claims: rbac.ScansViewHidden) -> list[TrustedDomainView]:
    return await service.list_domains(claims)


@router.post("", status_code=status.HTTP_201_CREATED)
async def add_domain(body: AddTrustedDomainRequest, claims: rbac.ScansOperateHidden) -> TrustedDomainView:
    return await service.add_domain(claims, body.target_url)


@router.post("/{domain_id}/verify")
async def verify_domain(domain_id: uuid.UUID, claims: rbac.ScansOperateHidden) -> TrustedDomainView:
    return await service.verify_domain(get_redis(), claims, domain_id)


@router.delete("/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_domain(domain_id: uuid.UUID, claims: rbac.ScansOperateHidden) -> None:
    await service.revoke_domain(claims, domain_id)


@router.post("/{domain_id}/scan", status_code=status.HTTP_202_ACCEPTED)
async def scan_domain(domain_id: uuid.UUID, claims: rbac.ScansOperateHidden) -> ScanSummary:
    return await service.scan_domain(get_redis(), claims, domain_id)
