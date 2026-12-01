"""Anomaly detection status (admin only, docs/admin/anomaly.md). Read-only: `audit.read`, the
permission of the audit & monitoring screen the status card sits on."""

from __future__ import annotations

from fastapi import APIRouter

from guardhub_api.anomaly import service
from guardhub_api.auth import rbac

router = APIRouter(prefix="/admin/anomaly", tags=["admin"])


@router.get("/status")
async def anomaly_status(claims: rbac.AuditRead) -> service.AnomalyStatus:
    return await service.status(claims)
