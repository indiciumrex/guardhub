"""Password reset e-mails (texts: notifications.json, passwordResetMail and passwordChangedMail), in
the account's language. Built here, sent only by the `api-jobs` worker (the one container with
SMTP egress): the reset link carries the one-time token, so its job keeps no result."""

from __future__ import annotations

from guardhub_api.alerts import render
from guardhub_api.alerts.delivery import send_email
from guardhub_api.alerts.render import AlertMessage

RESET_MINUTES = 30


def _loc(locale: str) -> str:
    return "tr" if locale.startswith("tr") else "en"


def build_reset(link: str, locale: str) -> AlertMessage:
    loc = _loc(locale)
    subject = render.one_line(render.text(loc, "passwordResetMail.subject"))
    body = render.text(loc, "passwordResetMail.body", minutes=str(RESET_MINUTES))
    note = render.text(loc, "passwordResetMail.note")
    return AlertMessage(subject=subject, text=f"{body}\n\n{link}\n\n{note}\n", html="", slack="")


def build_changed(forgot_link: str, locale: str) -> AlertMessage:
    loc = _loc(locale)
    subject = render.one_line(render.text(loc, "passwordChangedMail.subject"))
    body = render.text(loc, "passwordChangedMail.body")
    note = render.text(loc, "passwordChangedMail.note")
    return AlertMessage(subject=subject, text=f"{body}\n\n{note}\n\n{forgot_link}\n", html="", slack="")


async def send_reset(email: str, link: str, locale: str) -> None:
    await send_email(email, build_reset(link, locale))


async def send_changed(email: str, forgot_link: str, locale: str) -> None:
    await send_email(email, build_changed(forgot_link, locale))
