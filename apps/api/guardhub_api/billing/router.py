"""Billing routes: the customer's plan, trial and iyzico checkout, the admin's plans and
assignments, and iyzico's callback and webhook (triggers only: state comes from a re-fetch)."""

from __future__ import annotations

import logging
from urllib.parse import parse_qs

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

from guardhub_api.auth import rbac
from guardhub_api.auth.deps import FullSession
from guardhub_api.billing import checkout as customer_checkout
from guardhub_api.billing import iyzico_subscriptions as iyzico_subs
from guardhub_api.billing import service
from guardhub_api.billing.entitlements import PlanKey
from guardhub_api.common import ratelimit
from guardhub_api.common.crypto import keyed_hash
from guardhub_api.common.errors import NotFoundError
from guardhub_api.common.redis import get_redis
from guardhub_api.common.request_meta import client_ip
from guardhub_api.config import get_settings

router = APIRouter(prefix="/billing", tags=["billing"])
admin_router = APIRouter(prefix="/admin/billing", tags=["admin"])
public_router = APIRouter(prefix="/public", tags=["public"])


@public_router.get("/plans")
async def public_plans() -> service.PublicPlans:
    """The public price list for the landing page (no session, nothing about any account)."""
    return await iyzico_subs.public_price_list()


class TrialRequest(BaseModel):
    plan: PlanKey


@router.get("")
async def billing(claims: FullSession) -> service.BillingView:
    return await service.view(claims)


@router.post("/trial")
async def start_trial(body: TrialRequest, claims: FullSession) -> service.BillingView:
    return await service.start_trial(claims, body.plan)


@router.post("/checkout")
async def start_checkout(
    body: customer_checkout.CheckoutRequest, claims: FullSession
) -> customer_checkout.CheckoutForm:
    """iyzico's Subscription Checkout Form for a plan. Refused (409 billing_not_live) unless a
    checkout can open for this account (charging live, or the sandbox rehearsal), and (422
    kvkk_consent_required) unless the buyer accepted exactly the published KVKK notice."""
    return await customer_checkout.start(claims, body)


@router.get("/buyer")
async def saved_buyer(claims: FullSession) -> customer_checkout.SavedBuyer | None:
    """The buyer details saved at the last checkout (identity number masked), to prefill the form."""
    return await customer_checkout.saved_buyer(claims)


log = logging.getLogger(__name__)


def _caller(request: Request) -> str:
    return keyed_hash(get_settings().hash_pepper.get_secret_value(), client_ip(request))[:16]


@router.post("/iyzico/callback")
async def iyzico_callback(request: Request) -> RedirectResponse:
    """iyzico sends the browser here after the Checkout Form. The POSTed token only selects a
    checkout GuardHub started; its outcome comes from a server-to-server re-fetch."""
    base = get_settings().public_base_url.rstrip("/")
    allowed, _ = await ratelimit.hit(get_redis(), "iyzico-callback", _caller(request), limit=30, window=60)
    token = ""
    if allowed:
        body = (await request.body())[:4096]
        token = (parse_qs(body.decode(errors="replace")).get("token") or [""])[0]
    outcome = (
        await iyzico_subs.handle_callback(token) if token else iyzico_subs.CallbackOutcome(None, False, False)
    )
    if outcome.operator_test:  # an ops CLI sandbox checkout: back to the admin console
        return RedirectResponse(f"{base}/admin/billing?iyzico={outcome.status or 'unknown'}", status_code=303)
    done = outcome.status in ("active", "pending")
    test = "&test=1" if outcome.test else ""
    return RedirectResponse(
        f"{base}/account/plan?checkout={'done' if done else 'cancelled'}{test}", status_code=303
    )


@router.post("/webhook/{provider}")
async def webhook(provider: str, request: Request) -> dict[str, str]:
    """iyzico only (the one payment provider); any other provider is a quiet 404."""
    if provider != "iyzico":
        raise NotFoundError("not_found", "Not found.")
    body = await request.body()
    try:  # a trigger only; always the same 200 (no enumeration)
        outcome = await iyzico_subs.handle_webhook(
            body[:8192], request.headers.get(iyzico_subs.SIGNATURE_HEADER, ""), _caller(request)
        )
    except Exception:  # never a 5xx to iyzico; reconcile catches up
        log.exception("iyzico_webhook_failed")
        outcome = "error"
    log.info("iyzico_webhook", extra={"outcome": outcome})
    return {"result": "ok"}


@admin_router.get("")
async def admin_billing(claims: rbac.BillingView) -> service.AdminBillingView:
    return await service.admin_view(claims)


@admin_router.get("/iyzico")
async def admin_iyzico(claims: rbac.BillingView) -> iyzico_subs.IyzicoAdminView:
    return await iyzico_subs.admin_view(claims)


@admin_router.put("/plans/{key}")
async def update_plan(key: str, body: service.UpdatePlan, claims: rbac.BillingManage) -> service.PlanView:
    return await service.update_plan(claims, key, body)


@admin_router.post("/subscriptions")
async def assign_plan(body: service.AssignPlan, claims: rbac.PlansAssign) -> service.AdminSubscription:
    return await service.assign_plan(claims, body)
