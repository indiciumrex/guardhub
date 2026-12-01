"""Cost & resource routes (admin only, docs/admin/cost.md): the view needs `cost.view`; the unit
prices for the internal estimate need `config.manage` and every change is audited."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import Field

from guardhub_api.auth import rbac
from guardhub_api.cost import prices, service

router = APIRouter(prefix="/admin/cost", tags=["admin"])


class SetPricesRequest(prices.UnitPrices):
    reason: str = Field(default="", max_length=200)


@router.get("")
async def cost_view(claims: rbac.CostView, days: Annotated[int, Query()] = 30) -> service.CostView:
    return await service.view(claims, days)


@router.put("/prices")
async def set_prices(body: SetPricesRequest, claims: rbac.ConfigManage) -> service.PricesView:
    unit = prices.UnitPrices.model_validate(body.model_dump(exclude={"reason"}))
    return await service.set_prices(claims, unit, body.reason)
