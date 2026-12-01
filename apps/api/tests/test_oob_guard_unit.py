"""CD gate E-oob's operator CLI (guardhub_api.ops.oob_guard) without a database: reason hygiene,
exit codes (fail closed), and the event alert's mail (a fixed text, no count)."""

from __future__ import annotations

import uuid

import pytest

from guardhub_api.ops import oob_guard
from guardhub_api.opsalerts.service import EVENT_KINDS, Mail, build_mail


def test_reason_is_one_short_printable_line() -> None:
    assert oob_guard.clean_reason("probe answered\n000:0:\x1b[31m  x") == "probe answered 000:0: [31m x"
    assert len(oob_guard.clean_reason("a" * 1000)) == oob_guard.MAX_REASON
    assert oob_guard.clean_reason(" \n\t") == "unspecified"


async def _no_dispose() -> None:
    return None


async def test_any_failure_exits_non_zero(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def boom(reason: str) -> str:
        raise RuntimeError("active_ssrf is still on after switching it off")

    monkeypatch.setattr(oob_guard, "disable_ssrf", boom)
    monkeypatch.setattr(oob_guard, "dispose_engine", _no_dispose)
    assert await oob_guard._main("probe answered 000") == 1
    err = capsys.readouterr().err
    assert "FAILED" in err and "still on" in err


async def test_driver_errors_are_not_quoted(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def boom(reason: str) -> str:
        raise OSError("connect to postgresql://user:hunter2@db failed")

    monkeypatch.setattr(oob_guard, "disable_ssrf", boom)
    monkeypatch.setattr(oob_guard, "dispose_engine", _no_dispose)
    assert await oob_guard._main("x") == 1
    err = capsys.readouterr().err
    assert "OSError" in err and "hunter2" not in err


@pytest.mark.parametrize(
    ("state", "says"), [("switched_off", "switched off"), ("already_off", "already off")]
)
async def test_success_says_what_happened(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], state: str, says: str
) -> None:
    async def ok(reason: str) -> str:
        return state

    monkeypatch.setattr(oob_guard, "disable_ssrf", ok)
    monkeypatch.setattr(oob_guard, "dispose_engine", _no_dispose)
    monkeypatch.setattr(oob_guard, "_sentry_event", lambda state: None)
    assert await oob_guard._main("x") == 0
    out = capsys.readouterr().out
    assert says in out and "alarm raised" in out


def test_reason_is_required() -> None:
    with pytest.raises(SystemExit) as exc:
        oob_guard.main(["disable-ssrf"])
    assert exc.value.code == 2


def test_there_is_no_command_to_switch_ssrf_on() -> None:
    with pytest.raises(SystemExit) as exc:
        oob_guard.main(["enable-ssrf", "--reason", "x"])
    assert exc.value.code == 2


def test_event_alert_mail_has_a_fixed_text_and_a_link() -> None:
    assert "oob_unreachable" in EVENT_KINDS
    mail = Mail(alert_id=uuid.uuid4(), kind="oob_unreachable", value=1, threshold=1, escalation=False)
    en = build_mail(mail, "en")
    assert en.subject == "[GuardHub] Alert: OOB collaborator unreachable"
    assert "active_ssrf" in en.text and "threshold" not in en.text
    assert en.text.rstrip().endswith("/admin/alerts")
    tr = build_mail(mail, "tr")
    assert "OOB toplayıcısına ulaşılamıyor" in tr.subject and "active_ssrf" in tr.text
