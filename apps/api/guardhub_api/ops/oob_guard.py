"""Operator CLI: switch the `active_ssrf` module OFF because the OOB collaborator is unreachable.

  docker exec guardhub-<colour>-api-1 python -m guardhub_api.ops.oob_guard disable-ssrf --reason "<text>"

Run by CD gate E-oob (ops/deploy/cd.sh, g_oob) when the reachability probe fails: blind SSRF
cannot be confirmed without the collaborator, so the module must not stay on. As the 'system' DB
context it:

1. switches `active_ssrf` off with `registry.set_enabled` (audited `module.toggle`, actor
   `system:cd-oob-guard`) in its own transaction, so the switch holds even if a later step fails;
   already off: nothing is toggled (idempotent);
2. audits `ops.oob_unreachable` with the reason and what happened to the module;
3. raises the `oob_unreachable` ops alert (in-app at once; api-jobs mails every admin once and
   sends the webhook, docs/admin/alerts.md), or refreshes it if one is still unresolved;
4. reads the module back: it must be off;
5. best effort, never fails the run: one Sentry event (service api) when a DSN is configured.

Exit 0 when all of that held; 1 on any failure (CD then fails closed: red gate). It NEVER switches
SSRF on: re-enabling is a human admin action (Admin -> Modules, audited), see "OOB collaborator
unreachable" in ops/runbooks/production.md.
"""

from __future__ import annotations

import argparse
import asyncio
import sys

import sentry_sdk
from sqlalchemy import select

from guardhub_api.common import audit
from guardhub_api.common.observability import init_observability
from guardhub_api.db.models import Module
from guardhub_api.db.session import DbContext, db_session, dispose_engine
from guardhub_api.modules import registry
from guardhub_api.opsalerts import service as ops_alerts

SSRF = "active_ssrf"
ACTOR = "system:cd-oob-guard"
MAX_REASON = 300


def clean_reason(raw: str) -> str:
    """One printable line, at most MAX_REASON characters (it goes into the audit log and alert)."""
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in raw).split())
    return text[:MAX_REASON] or "unspecified"


async def disable_ssrf(reason: str) -> str:
    """Switch active_ssrf off, audit, raise the alarm. Returns 'switched_off' or 'already_off'."""
    reason = clean_reason(reason)
    async with db_session(DbContext.system()) as session:
        module = (
            await session.execute(select(Module).where(Module.key == SSRF).with_for_update())
        ).scalar_one_or_none()
        if module is None:
            raise RuntimeError(f"module {SSRF} does not exist")
        state = "switched_off" if module.enabled_global else "already_off"
        if module.enabled_global:
            await registry.set_enabled(session, key=SSRF, enabled=False, actor=ACTOR)
    async with db_session(DbContext.system()) as session:
        await audit.record(
            session,
            actor=ACTOR,
            action="ops.oob_unreachable",
            target=SSRF,
            metadata={"reason": reason, "ssrf": state},
        )
        await ops_alerts.raise_event(
            session, "oob_unreachable", actor=ACTOR, detail={"reason": reason, "ssrf": state}
        )
    async with db_session(DbContext.system()) as session:
        on = (await session.execute(select(Module.enabled_global).where(Module.key == SSRF))).scalar_one()
    if on:
        raise RuntimeError(f"{SSRF} is still on after switching it off")
    return state


def _sentry_event(state: str) -> None:
    """One error event (counts and state only, no reason text). Best effort."""
    try:
        if init_observability("api"):
            sentry_sdk.capture_message(f"OOB collaborator unreachable: {SSRF} {state}", level="error")
            sentry_sdk.flush(timeout=5)
    except Exception:  # noqa: S110 - the alarm is already recorded in-app; Sentry is extra
        pass


async def _main(reason: str) -> int:
    try:
        state = await disable_ssrf(reason)
    except Exception as exc:
        # only our own messages are printed in full: a driver error could quote connection details
        detail = f": {exc}" if isinstance(exc, RuntimeError) else ""
        msg = f"FAILED: switching {SSRF} off or raising the alarm ({type(exc).__name__}{detail})"
        print(msg, file=sys.stderr)
        return 1
    finally:
        await dispose_engine()
    _sentry_event(state)
    if state == "already_off":
        print(f"{SSRF} was already off; oob_unreachable alarm raised (audited)")
    else:
        print(f"{SSRF} switched off; oob_unreachable alarm raised (audited)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m guardhub_api.ops.oob_guard",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)
    off = sub.add_parser("disable-ssrf", help="switch active_ssrf off and raise the oob_unreachable alarm")
    off.add_argument("--reason", required=True, help="why (one line, kept in the audit log and the alert)")
    args = parser.parse_args(argv)
    return asyncio.run(_main(args.reason))


if __name__ == "__main__":
    raise SystemExit(main())
