"""Per-scan PDF report (docs/customer/scan-pdf-report.md): a real PDF, embedded DejaVu (Turkish
glyphs, never Helvetica), the observational label exactly when the scan was observe-only,
escaped text, and the file name."""

from __future__ import annotations

import re
import uuid
import zlib
from collections.abc import Iterable
from datetime import UTC, datetime

import pytest
from reportlab.platypus import Flowable, KeepTogether, ListFlowable, Paragraph, Table

from guardhub_api.findings.taxonomy import classify
from guardhub_api.intel.service import ThreatView
from guardhub_api.reports import scan_pdf
from guardhub_api.reports.scan_pdf import ScanReportData, build_story, file_name, render_pdf
from guardhub_api.scans.schemas import EvidenceView, FindingView, ProgressItem, ScanView, SeverityCounts

TURKISH = "Şifre dosyası açıkta: ğüşıöç İĞÜŞÖÇ"
OBSERVE_EN = "Observational scan — passive observation only, no active testing was performed"
OBSERVE_TR = "Gözlemsel tarama — yalnızca pasif gözlem, aktif test yapılmadı"


def _finding(severity: str, title: str, *, payload: str = "API_KEY=****wxyz") -> FindingView:
    return FindingView(
        id=uuid.uuid4(),
        check_id="exposed_env",
        finding_key="env_file_exposed",
        severity=severity,  # type: ignore[arg-type]
        title=title,
        summary="A .env file is reachable.",
        why="It can hold passwords.",
        fix="1. Remove `.env` from the web root. 2. Rotate every key in it.",
        evidence=EvidenceView(
            kind="http_response", location="https://shop.example.com/.env", redacted_payload=payload
        ),
        status="open",
    )


def _view(*, trigger: str = "manual", findings: list[FindingView] | None = None) -> ScanView:
    findings = (
        findings if findings is not None else [_finding("critical", "Exposed .env"), _finding("low", "Minor")]
    )
    counts = {
        s: sum(1 for f in findings if f.severity == s) for s in ("critical", "high", "medium", "low", "info")
    }
    when = datetime(2026, 11, 30, 9, 15, tzinfo=UTC)
    return ScanView(
        id=uuid.uuid4(),
        project_id=None,
        target_url="https://shop.example.com",
        status="done",
        trigger=trigger,  # type: ignore[arg-type]
        score=68,
        finding_counts=SeverityCounts(**counts),
        failed_checks=["tls_depth"],
        created_at=when,
        started_at=when,
        finished_at=when,
        error=None,
        progress=[
            ProgressItem(check_id="exposed_env", name="Exposed .env", status="done"),
            ProgressItem(check_id="tls_depth", name="TLS depth", status="failed", reason="budget_exceeded"),
        ],
        findings=findings,
    )


def _data(view: ScanView, locale: str = "en") -> ScanReportData:
    return ScanReportData(view=view, locale=locale, generated_at=datetime(2026, 12, 1, 10, 0, tzinfo=UTC))


def _story_text(flowables: Iterable[object]) -> str:
    out: list[str] = []
    for f in flowables:
        if isinstance(f, Paragraph):
            out.append(f.getPlainText())
        elif isinstance(f, Table):
            for row in f._cellvalues:
                out.append(_story_text(c if isinstance(c, list) else [c] for c in row))
        elif isinstance(f, KeepTogether | ListFlowable):
            out.append(_story_text(f._content))  # a list's items, once laid out, are indenters
        elif isinstance(f, list | tuple):
            out.append(_story_text(f))
        elif isinstance(f, Flowable):
            for attr in ("_flowables", "_content", "_flowable"):
                inner = getattr(f, attr, None)
                if inner is not None:
                    out.append(_story_text(inner if isinstance(inner, list | tuple) else [inner]))
                    break
    return "\n".join(out)


def _streams(pdf: bytes) -> bytes:
    """Every content/font stream of the PDF, inflated (no PDF library needed)."""
    out = []
    for raw in re.findall(rb"(?<!end)stream\r?\n(.*?)endstream", pdf, flags=re.S):
        try:
            out.append(zlib.decompress(raw))
        except zlib.error:
            out.append(raw)
    return b"\n".join(out)


def test_renders_a_real_pdf_with_embedded_dejavu_not_helvetica() -> None:
    pdf = render_pdf(_data(_view()))
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert b"/FontFile2" in pdf  # an embedded TrueType program
    assert b"DejaVuSans" in pdf
    assert b"Helvetica" not in pdf and b"Times-Roman" not in pdf and b"/Courier" not in pdf
    # several pages: cover, summary, findings; every page has the footer
    assert len(re.findall(rb"/Type /Page\b", pdf)) >= 3


def test_turkish_text_is_drawn_with_the_embedded_font() -> None:
    view = _view(findings=[_finding("high", TURKISH, payload="parola=****ğış")])
    data = _data(view, "tr")
    story = _story_text(build_story(data))
    assert TURKISH in story
    assert "Yönetici özeti" in story and "Bulgu ayrıntıları" in story
    assert "Yüksek" in story  # the localised severity label
    pdf = render_pdf(data)
    assert b"Helvetica" not in pdf
    # the embedded subset's ToUnicode map carries the Turkish letters (U+015F, U+011F, U+0131, U+0130, U+015E, U+011E)
    inflated = _streams(pdf).lower()
    for code in (b"015f", b"011f", b"0131", b"0130", b"015e", b"011e"):
        assert code in inflated, code
    # and the font really has those glyphs (no tofu)
    scan_pdf.register_fonts()
    from reportlab.pdfbase import pdfmetrics

    face = pdfmetrics.getFont(scan_pdf.SANS).face  # type: ignore[attr-defined]
    assert all(ord(ch) in face.charToGlyph for ch in TURKISH if not ch.isspace())


@pytest.mark.parametrize(("locale", "label"), [("en", OBSERVE_EN), ("tr", OBSERVE_TR)])
def test_observational_label_only_on_observe_scans(locale: str, label: str) -> None:
    observe = _story_text(build_story(_data(_view(trigger="observe"), locale)))
    assert observe.count(label) >= 2  # on the cover and in the executive summary
    full = _story_text(build_story(_data(_view(trigger="manual"), locale)))
    assert label not in full
    assert render_pdf(_data(_view(trigger="observe"), locale)).startswith(b"%PDF")


def test_content_summary_scope_and_references() -> None:
    view = _view()
    critical = view.findings[0]
    data = ScanReportData(
        view=view,
        locale="en",
        generated_at=datetime(2026, 12, 1, tzinfo=UTC),
        references={
            critical.id: classify("dependency_vulns", "vulnerable_dependency", {"advisory": "CVE-2021-44228"})
        },
        threats={
            critical.id: ThreatView(
                kev=True,
                kev_cves=["CVE-2021-44228"],
                kev_date_added="2021-12-10",
                ransomware=True,
                epss=0.97,
                epss_percentile=0.999,
                epss_cve="CVE-2021-44228",
                intel_fetched_at=None,
            )
        },
    )
    text = _story_text(build_story(data))
    assert "Executive summary" in text and "Findings by severity" in text
    assert "Critical or high-severity findings: 1." in text
    assert "Full scan" in text
    assert "Stopped early to protect the site (safe stop)" in text  # tls_depth: budget_exceeded
    assert "CWE-1395" in text and "CVE-2021-44228" in text
    assert "Listed in CISA KEV" in text and "EPSS 97.0%" in text
    assert "Remove .env from the web root." in text  # numbered fix steps, `code` kept as text
    assert "API_KEY=****wxyz" in text  # the masked payload exactly as the UI shows it


def test_markup_in_texts_is_escaped_never_interpreted() -> None:
    hostile = "<img src='/etc/passwd' width='1' height='1'/><b>x</b> & <font name='Helvetica'>y</font>"
    view = _view(findings=[_finding("medium", hostile, payload=hostile)])
    text = _story_text(build_story(_data(view)))
    assert hostile in text
    pdf = render_pdf(_data(view))
    assert b"Helvetica" not in pdf
    assert b"/Subtype /Image" not in pdf  # no image was loaded from the markup


def test_no_findings_still_renders() -> None:
    view = _view(findings=[])
    text = _story_text(build_story(_data(view)))
    assert "No issues found." in text
    assert render_pdf(_data(view)).startswith(b"%PDF")


def test_file_name_and_locale() -> None:
    view = _view()
    assert file_name(view) == "guardhub-report-shop.example.com-2026-11-30.pdf"
    odd = view.model_copy(update={"target_url": 'https://we"ird_host.example:8443/x'})
    assert re.fullmatch(r"guardhub-report-[a-z0-9.-]+-2026-11-30\.pdf", file_name(odd))
    assert scan_pdf.report_locale("tr") == "tr"
    assert scan_pdf.report_locale("de") == "en"
    assert scan_pdf.report_locale("en") == "en"


def test_fix_steps_follow_the_web_rules() -> None:
    assert scan_pdf.split_fix_steps("1. One. 2. Two.") == ["One.", "Two."]
    assert scan_pdf.split_fix_steps("- a\n- b") == ["a", "b"]
    assert scan_pdf.split_fix_steps("Just do it.") == ["Just do it."]


async def test_endpoint_needs_a_session() -> None:
    import httpx

    from guardhub_api.main import app

    transport = httpx.ASGITransport(app=app, client=("198.51.100.20", 40000))
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        r = await c.get(f"/api/v1/scans/{uuid.uuid4()}/report.pdf")
    assert r.status_code == 401
    assert "application/pdf" not in r.headers.get("content-type", "")
