"""Per-scan PDF report (docs/customer/scan-pdf-report.md): what a customer sends to their client.

Rendering only: the caller (scans/report.py) has already authorised the request and passes the
same `ScanView` the scan page shows, so the texts are the curated, localised catalog texts and the
evidence is exactly the masked payload the UI shows (redacted by the scanner before it was stored;
never a raw secret, cookie, token, Authorization header or full response body).

- Offline: reportlab only, no network, no system fonts. DejaVu Sans (vendored in ./fonts with its
  licence) is embedded, because the PDF base-14 fonts cannot draw Turkish letters (ş, ğ, İ, dotless i).
- Every dynamic value is XML-escaped before it reaches a reportlab Paragraph, so a finding text or
  evidence can never inject markup (`<img src=...>` would otherwise make reportlab read a file).
- Severity is never colour alone: every coloured mark carries its text label and count.
- A4, the GuardHub brand (§8.1) with "Powered by HKSolutions", page X of Y on every page.
"""

from __future__ import annotations

import io
import re
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache, partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Flowable,
    Frame,
    KeepTogether,
    ListFlowable,
    ListItem,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from guardhub_api.alerts.render import text as notification_text
from guardhub_api.findings.scoring import SEVERITY_ORDER
from guardhub_api.findings.taxonomy import Classification
from guardhub_api.intel.service import ThreatView
from guardhub_api.scans.ingest import SAFE_STOP_REASONS
from guardhub_api.scans.schemas import FindingView, ScanView

REPORT_LOCALES = ("en", "tr")
FONT_DIR = Path(__file__).resolve().parent / "fonts"
SANS, SANS_BOLD, MONO = "DejaVuSans", "DejaVuSans-Bold", "DejaVuSansMono"

# brand (packages/shared/brand/README.md)
NAVY_950 = colors.HexColor("#071833")
NAVY_900 = colors.HexColor("#0B2545")
NAVY_800 = colors.HexColor("#13315C")
TEAL_700 = colors.HexColor("#0F766E")
TEAL_500 = colors.HexColor("#14B8A6")
TEAL_400 = colors.HexColor("#2DD4BF")
TEAL_300 = colors.HexColor("#5EEAD4")
SLATE_50 = colors.HexColor("#F8FAFC")
SLATE_100 = colors.HexColor("#F1F5F9")
SLATE_200 = colors.HexColor("#E2E8F0")
SLATE_300 = colors.HexColor("#CBD5E1")
SLATE_600 = colors.HexColor("#475569")
SLATE_700 = colors.HexColor("#334155")
AMBER_50 = colors.HexColor("#FFFBEB")
AMBER_700 = colors.HexColor("#B45309")
AMBER_950 = colors.HexColor("#451A03")
# severity fills: white bold text on each is at least 4.5:1 (WCAG AA)
SEVERITY_COLOURS = {
    "critical": colors.HexColor("#B91C1C"),
    "high": colors.HexColor("#C2410C"),
    "medium": colors.HexColor("#A16207"),
    "low": colors.HexColor("#0369A1"),
    "info": colors.HexColor("#475569"),
}

# Customer-friendly scope groups: the ~18 internal checks collapse to a handful of plain-language
# areas in the report, instead of one repetitive row per check. Every known check_id maps to
# exactly one group; a unit test (test_scan_pdf_unit) fails if a new check_id is left unmapped.
REPORT_GROUPS: tuple[str, ...] = ("transport", "headers", "dns", "exposure", "webcontent", "active", "repo")
CHECK_GROUP: dict[str, str] = {
    "tls_cert": "transport",
    "tls_config": "transport",
    "tls_depth": "transport",
    "security_headers": "headers",
    "http_hardening": "headers",
    "header_quality": "headers",
    "cookie_depth": "headers",
    "dns_email": "dns",
    "subdomain_takeover": "dns",
    "dns_depth": "dns",
    "exposed_env": "exposure",
    "open_admin": "exposure",
    "default_creds": "exposure",
    "info_leak": "exposure",
    "exposed_files": "exposure",
    "js_libraries": "webcontent",
    "content_signals": "webcontent",
    "form_security": "webcontent",
    "js_secrets": "webcontent",
    "compute_console": "exposure",
    "source_maps": "exposure",
    "cloud_storage": "exposure",
    "graphql_exposure": "exposure",
    "security_txt": "exposure",
    "exposed_services": "exposure",
    "weak_signing_keys": "exposure",
    "cms_exposure": "exposure",
    "baas_config": "webcontent",
    "oidc_config": "exposure",
    "ssh_config": "exposure",
    "domain_registration": "dns",
    "third_party_scripts": "webcontent",
    "active_xss": "active",
    "active_sqli": "active",
    "active_path_traversal": "active",
    "active_cmdi": "active",
    "active_ssti": "active",
    "active_crlf": "active",
    "active_graphql": "active",
    "active_redirect": "active",
    "active_cors": "active",
    "active_ssrf": "active",
    "active_idor": "active",
    "active_auth": "active",
    "active_forms": "active",
    "dependency_vulns": "repo",
    "repo_secrets": "repo",
}
ACTIVE_CHECK_IDS: frozenset[str] = frozenset(cid for cid, group in CHECK_GROUP.items() if group == "active")

PAGE_W, PAGE_H = A4
MARGIN_X = 20 * mm
MARGIN_TOP = 26 * mm
MARGIN_BOTTOM = 22 * mm
COVER_BAND_H = 102 * mm
CONTENT_W = PAGE_W - 2 * MARGIN_X
BODY_H = PAGE_H - MARGIN_TOP - MARGIN_BOTTOM
KEEP_TOGETHER_MAX = BODY_H * 0.5  # a finding up to half a page is never split across pages

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_BULLET = re.compile(r"^\s*(?:\d+[.)]|[-*•])\s+")
_INLINE_STEP = re.compile(r"\s+(?=\d+[.)]\s)")
_CODE = re.compile(r"(`[^`]+`)")
_HOST_SAFE = re.compile(r"[^a-z0-9.-]+")

# reportlab keeps per-process state (font subsets, rl_config): one report at a time is enough.
_RENDER_LOCK = threading.Lock()


@dataclass(frozen=True, slots=True)
class ScanReportData:
    view: ScanView
    locale: str  # "en" or "tr"
    generated_at: datetime
    references: dict[uuid.UUID, Classification] = field(default_factory=dict)
    threats: dict[uuid.UUID, ThreatView] = field(default_factory=dict)


# ---- helpers ----


@lru_cache(maxsize=1)
def register_fonts() -> None:
    """Register the embedded fonts once per process (idempotent)."""
    pdfmetrics.registerFont(TTFont(SANS, str(FONT_DIR / "DejaVuSans.ttf")))
    pdfmetrics.registerFont(TTFont(SANS_BOLD, str(FONT_DIR / "DejaVuSans-Bold.ttf")))
    pdfmetrics.registerFont(TTFont(MONO, str(FONT_DIR / "DejaVuSansMono.ttf")))
    pdfmetrics.registerFontFamily(SANS, normal=SANS, bold=SANS_BOLD, italic=SANS, boldItalic=SANS_BOLD)


def report_locale(locale: str) -> str:
    """The report is written in English or Turkish only; every other locale gets English."""
    return "tr" if locale.lower().startswith("tr") else "en"


def host_of(target: str) -> str:
    host = urlsplit(target).hostname if "://" in target else target.split("/", maxsplit=1)[0]
    return (host or target).rstrip(".")


def file_name(view: ScanView) -> str:
    """guardhub-report-<host>-<yyyy-mm-dd>.pdf (the scan's date, UTC); safe for a header."""
    host = _HOST_SAFE.sub("-", host_of(view.target_url).lower()).strip("-.") or "site"
    when = view.finished_at or view.created_at
    return f"guardhub-report-{host[:100]}-{when:%Y-%m-%d}.pdf"


def _when(value: datetime | None) -> str:
    return f"{value:%Y-%m-%d %H:%M} UTC" if value else "-"


def _clean(value: str) -> str:
    return _CONTROL.sub("", value)


def _x(value: str) -> str:
    """Escape for reportlab's paragraph markup (text only, never markup)."""
    return escape(_clean(value))


def _rating(score: int, counts: dict[str, int]) -> str:
    """Rating label from the worst severity present, not the number alone: a comfortable score
    never reads "Looking good" while real Medium issues (e.g. broken SPF + no HTTPS redirect) are
    open. Presentation only — the numeric score stays the deterministic catalog score."""
    if counts["critical"] + counts["high"] > 0:
        return "poor"
    if counts["medium"] > 0:
        return "fair"
    if score >= 80:
        return "good"
    return "fair"


def split_fix_steps(fix: str) -> list[str]:
    """Same rules as the web (components/scan/FixSteps.tsx): lines or "1." prefixes are steps."""
    lines = [line.strip() for line in fix.splitlines() if line.strip()]
    if len(lines) > 1:
        return [_BULLET.sub("", line) for line in lines]
    inline = [part.strip() for part in _INLINE_STEP.split(fix)]
    if re.match(r"^\s*1[.)]\s", fix) and len(inline) > 1:
        return [s for s in (_BULLET.sub("", part) for part in inline) if s]
    return [_BULLET.sub("", line) for line in lines]


def _with_code(text: str) -> str:
    out = []
    for part in _CODE.split(text):
        if part.startswith("`") and part.endswith("`") and len(part) > 2:
            out.append(f'<font name="{MONO}" size="8.2">{_x(part[1:-1])}</font>')
        else:
            out.append(_x(part))
    return "".join(out)


def _preformatted(value: str) -> str:
    """Masked evidence as text: line breaks kept, leading indentation kept, long tokens wrap."""
    lines = _clean(value).replace("\r\n", "\n").replace("\t", "    ").split("\n")
    out = []
    for line in lines:
        stripped = line.lstrip(" ")
        out.append("&nbsp;" * (len(line) - len(stripped)) + escape(stripped))
    return "<br/>".join(out)


# ---- the brand mark (packages/shared/brand/mark.svg, 48 x 48 grid) ----


def draw_mark(canv: Canvas, x: float, y: float, size: float, *, dark: bool = False) -> None:
    """The shield mark with its bottom-left corner at (x, y). `dark`: the dark-background variant."""
    s = size / 48.0

    def pt(px: float, py: float) -> tuple[float, float]:
        return x + px * s, y + (48 - py) * s

    face, side, line = (TEAL_400, TEAL_500, NAVY_950) if dark else (NAVY_900, NAVY_800, TEAL_400)
    canv.saveState()
    shield = canv.beginPath()
    shield.moveTo(*pt(24, 3.5))
    shield.lineTo(*pt(40.5, 9.6))
    shield.lineTo(*pt(40.5, 21.7))
    shield.curveTo(*pt(40.5, 32.1), *pt(33.6, 41.2), *pt(24, 44.5))
    shield.curveTo(*pt(14.4, 41.2), *pt(7.5, 32.1), *pt(7.5, 21.7))
    shield.lineTo(*pt(7.5, 9.6))
    shield.close()
    canv.setFillColor(face)
    canv.drawPath(shield, stroke=0, fill=1)
    half = canv.beginPath()
    half.moveTo(*pt(24, 3.5))
    half.lineTo(*pt(40.5, 9.6))
    half.lineTo(*pt(40.5, 21.7))
    half.curveTo(*pt(40.5, 32.1), *pt(33.6, 41.2), *pt(24, 44.5))
    half.close()
    canv.setFillColor(side)
    canv.drawPath(half, stroke=0, fill=1)
    inner = canv.beginPath()
    inner.moveTo(*pt(24, 8.9))
    inner.lineTo(*pt(35.5, 13.2))
    inner.lineTo(*pt(35.5, 21.7))
    inner.curveTo(*pt(35.5, 29.3), *pt(30.7, 36.1), *pt(24, 38.8))
    inner.curveTo(*pt(17.3, 36.1), *pt(12.5, 29.3), *pt(12.5, 21.7))
    inner.lineTo(*pt(12.5, 13.2))
    inner.close()
    canv.setStrokeColor(line)
    canv.setStrokeAlpha(0.35)
    canv.setLineWidth(1.2 * s)
    canv.drawPath(inner, stroke=1, fill=0)
    canv.setStrokeAlpha(1)
    check = canv.beginPath()
    check.moveTo(*pt(16.8, 23.6))
    check.lineTo(*pt(21.8, 28.6))
    check.lineTo(*pt(31.4, 18.8))
    canv.setLineWidth(3.6 * s)
    canv.setLineCap(1)
    canv.setLineJoin(1)
    canv.drawPath(check, stroke=1, fill=0)
    canv.restoreState()


def draw_wordmark(canv: Canvas, x: float, y: float, size: float, *, dark: bool = False) -> float:
    """ "Guard" + "Hub" on the baseline y; returns the width drawn."""
    canv.setFont(SANS_BOLD, size)
    canv.setFillColor(colors.white if dark else NAVY_900)
    canv.drawString(x, y, "Guard")
    w = pdfmetrics.stringWidth("Guard", SANS_BOLD, size)
    canv.setFillColor(TEAL_300 if dark else TEAL_700)
    canv.drawString(x + w, y, "Hub")
    return w + pdfmetrics.stringWidth("Hub", SANS_BOLD, size)


def _fit(text: str, font: str, size: float, width: float, minimum: float) -> tuple[str, float]:
    """The largest size down to `minimum` that fits; then an ellipsis."""
    while size > minimum and pdfmetrics.stringWidth(text, font, size) > width:
        size -= 0.5
    if pdfmetrics.stringWidth(text, font, size) <= width:
        return text, size
    while text and pdfmetrics.stringWidth(text + "…", font, size) > width:
        text = text[:-1]
    return text + "…", size


# ---- styles ----


@lru_cache(maxsize=1)
def _styles() -> dict[str, ParagraphStyle]:
    base = ParagraphStyle(
        "body",
        fontName=SANS,
        bulletFontName=SANS,
        fontSize=9.5,
        leading=14,
        textColor=SLATE_700,
        alignment=TA_LEFT,
    )
    return {
        "body": base,
        "small": ParagraphStyle("small", parent=base, fontSize=8, leading=11.5, textColor=SLATE_600),
        "h1": ParagraphStyle(
            "h1", parent=base, fontName=SANS_BOLD, fontSize=18, leading=23, textColor=NAVY_900, spaceAfter=8
        ),
        "h2": ParagraphStyle(
            "h2",
            parent=base,
            fontName=SANS_BOLD,
            fontSize=12,
            leading=16,
            textColor=NAVY_900,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "label": ParagraphStyle(
            "label", parent=base, fontName=SANS_BOLD, fontSize=8.5, leading=12, textColor=NAVY_900
        ),
        "value": ParagraphStyle("value", parent=base, fontSize=9.5, leading=13, textColor=NAVY_950),
        "cell": ParagraphStyle("cell", parent=base, fontSize=9, leading=12.5),
        "cellBold": ParagraphStyle(
            "cellBold", parent=base, fontName=SANS_BOLD, fontSize=9, leading=12.5, textColor=NAVY_900
        ),
        "tileLabel": ParagraphStyle(
            "tileLabel", parent=base, fontSize=8, leading=11, textColor=SLATE_600, spaceAfter=3
        ),
        "tileValue": ParagraphStyle(
            "tileValue", parent=base, fontName=SANS_BOLD, fontSize=20, leading=24, textColor=NAVY_900
        ),
        "tileNote": ParagraphStyle("tileNote", parent=base, fontSize=8.5, leading=11.5, textColor=SLATE_700),
        "pill": ParagraphStyle(
            "pill", parent=base, fontName=SANS_BOLD, fontSize=8, leading=10, textColor=colors.white
        ),
        "findingTitle": ParagraphStyle(
            "findingTitle", parent=base, fontName=SANS_BOLD, fontSize=11, leading=14.5, textColor=NAVY_950
        ),
        "fieldLabel": ParagraphStyle(
            "fieldLabel",
            parent=base,
            fontName=SANS_BOLD,
            fontSize=8.5,
            leading=12,
            textColor=NAVY_900,
            spaceBefore=6,
            spaceAfter=1.5,
            keepWithNext=1,  # a field label never ends a page alone
        ),
        "evidence": ParagraphStyle(
            "evidence",
            parent=base,
            fontName=MONO,
            fontSize=7.6,
            leading=10.4,
            textColor=NAVY_950,
            backColor=SLATE_50,
            borderColor=SLATE_200,
            borderWidth=0.6,
            borderPadding=6,
            spaceBefore=6,
            spaceAfter=6,
            leftIndent=6,
            rightIndent=6,
        ),
        "observeTitle": ParagraphStyle(
            "observeTitle", parent=base, fontName=SANS_BOLD, fontSize=10, leading=13.5, textColor=AMBER_950
        ),
        "observeBody": ParagraphStyle(
            "observeBody", parent=base, fontSize=8.5, leading=12, textColor=AMBER_950
        ),
    }


# ---- flowables ----


def _table_style(commands: Sequence[Any]) -> TableStyle:
    """Every table cell in the embedded font (a plain string cell would otherwise use Helvetica)."""
    return TableStyle([("FONTNAME", (0, 0), (-1, -1), SANS), *commands])


class SeverityBar(Flowable):
    """One horizontal bar (share of all findings) on a light track. The row it sits in carries the
    severity name and the count as text, so the bar is never the only signal."""

    def __init__(self, share: float, colour: colors.Color, width: float, height: float = 9) -> None:
        super().__init__()
        self.share, self.colour, self.width, self.height = max(0.0, min(1.0, share)), colour, width, height

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:  # noqa: N803
        return self.width, self.height

    def draw(self) -> None:
        # drawn on the canvas directly: a graphics Drawing would reference a base-14 font
        canv = self.canv
        canv.saveState()
        canv.setFillColor(SLATE_100)
        canv.roundRect(0, 0, self.width, self.height, 2, stroke=0, fill=1)
        if self.share > 0:
            canv.setFillColor(self.colour)
            canv.roundRect(0, 0, max(4.0, self.width * self.share), self.height, 2, stroke=0, fill=1)
        canv.restoreState()


class SeverityDonut(Flowable):
    """A doughnut of the findings by severity, one wedge per level, on the executive summary. It is
    a visual summary only: the "findings by severity" table beside it carries every name, count and
    share as text, so severity is never conveyed by the chart's colour alone (WCAG 1.4.1)."""

    def __init__(self, counts: dict[str, int], label: str, size: float = 40 * mm) -> None:
        super().__init__()
        self.counts, self.label, self.size = counts, label, size

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:  # noqa: N803
        return self.size, self.size

    def draw(self) -> None:
        canv = self.canv
        cx = cy = self.size / 2
        r = self.size / 2
        total = sum(self.counts.values())
        canv.saveState()
        if total == 0:
            canv.setFillColor(SLATE_100)
            canv.circle(cx, cy, r, stroke=0, fill=1)
        else:
            canv.setLineWidth(1.6)
            canv.setLineJoin(1)
            start = 90.0  # 12 o'clock, clockwise
            for sev in SEVERITY_ORDER:
                n = self.counts.get(sev, 0)
                if n <= 0:
                    continue
                extent = -360.0 * n / total
                canv.setFillColor(SEVERITY_COLOURS[sev])
                canv.setStrokeColor(colors.white)
                canv.wedge(cx - r, cy - r, cx + r, cy + r, start, extent, stroke=1, fill=1)
                start += extent
        canv.setFillColor(colors.white)  # punch the hole
        canv.circle(cx, cy, r * 0.56, stroke=0, fill=1)
        canv.setFillColor(NAVY_900)
        canv.setFont(SANS_BOLD, 15)
        canv.drawCentredString(cx, cy + 1.5, str(total))
        canv.setFont(SANS, 6.5)
        canv.setFillColor(SLATE_600)
        canv.drawCentredString(cx, cy - 7, self.label)
        canv.restoreState()


class _Texts:
    def __init__(self, locale: str) -> None:
        self.locale = locale

    def __call__(self, key: str, **params: str) -> str:
        return notification_text(self.locale, f"scanReport.{key}", **params)

    def raw(self, key: str, **params: str) -> str:
        return notification_text(self.locale, key, **params)

    def severity(self, severity: str) -> str:
        return self.raw(f"severity.{severity}")

    def brand_line(self) -> str:
        return f"{self.raw('brand.name')} · {self.raw('brand.powered_by')}"


def _pill(t: _Texts, severity: str, width: float = 24 * mm) -> Table:
    pill = Table([[Paragraph(_x(t.severity(severity)), _styles()["pill"])]], colWidths=[width])
    pill.setStyle(
        _table_style(
            [
                ("BACKGROUND", (0, 0), (-1, -1), SEVERITY_COLOURS[severity]),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("ROUNDEDCORNERS", [3, 3, 3, 3]),
            ]
        )
    )
    return pill


def observational_box(t: _Texts) -> Table:
    st = _styles()
    box = Table(
        [
            [Paragraph(_x(t("observeLabel")), st["observeTitle"])],
            [Paragraph(_x(t("observeBody")), st["observeBody"])],
        ],
        colWidths=[CONTENT_W],
    )
    box.setStyle(
        _table_style(
            [
                ("BACKGROUND", (0, 0), (-1, -1), AMBER_50),
                ("BOX", (0, 0), (-1, -1), 1.6, AMBER_700),
                ("LINEBEFORE", (0, 0), (0, -1), 5, AMBER_700),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (0, 0), 9),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 9),
                ("TOPPADDING", (0, 1), (-1, -1), 3),
            ]
        )
    )
    return box


def _key_values(rows: Sequence[tuple[str, Any]]) -> Table:
    st = _styles()
    data = [
        [Paragraph(_x(label), st["label"]), v if isinstance(v, Flowable) else Paragraph(v, st["value"])]
        for label, v in rows
    ]
    table = Table(data, colWidths=[42 * mm, CONTENT_W - 42 * mm])
    table.setStyle(
        _table_style(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -2), 0.5, SLATE_200),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    return table


def _counts(view: ScanView) -> dict[str, int]:
    return {s: int(getattr(view.finding_counts, s)) for s in SEVERITY_ORDER}


def _tiles(t: _Texts, view: ScanView) -> Table:
    st = _styles()
    counts = _counts(view)
    total = sum(counts.values())
    urgent = counts["critical"] + counts["high"]
    if view.score is None:
        score_cell = [Paragraph(_x(t("score")), st["tileLabel"]), Paragraph(_x(t("noScore")), st["tileNote"])]
    else:
        score_cell = [
            Paragraph(_x(t("score")), st["tileLabel"]),
            Paragraph(f'{view.score}<font size="10" color="#475569"> / 100</font>', st["tileValue"]),
            Paragraph(_x(t(f"rating.{_rating(view.score, counts)}")), st["tileNote"]),
        ]
    total_cell = [
        Paragraph(_x(t("totalFindings")), st["tileLabel"]),
        Paragraph(str(total), st["tileValue"]),
    ]
    urgent_cell = [
        Paragraph(_x(f"{t.severity('critical')} + {t.severity('high')}"), st["tileLabel"]),
        Paragraph(str(urgent), st["tileValue"]),
    ]
    gap = 4 * mm
    w = (CONTENT_W - 2 * gap) / 3
    table = Table([[score_cell, "", total_cell, "", urgent_cell]], colWidths=[w, gap, w, gap, w])
    style: list[tuple[Any, ...]] = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]
    for col in (0, 2, 4):
        style += [
            ("BACKGROUND", (col, 0), (col, 0), SLATE_50),
            ("BOX", (col, 0), (col, 0), 0.6, SLATE_200),
            ("LINEABOVE", (col, 0), (col, 0), 3, TEAL_700),
        ]
    table.setStyle(_table_style(style))
    return table


def _distribution(t: _Texts, view: ScanView) -> Table:
    st = _styles()
    counts = _counts(view)
    total = sum(counts.values())
    bar_w = CONTENT_W - 30 * mm - 22 * mm - 26 * mm - 8
    header = [
        Paragraph(_x(t("colSeverity")), st["cellBold"]),
        Paragraph(_x(t("colCount")), st["cellBold"]),
        Paragraph(_x(t("colShare")), st["cellBold"]),
        "",
    ]
    rows: list[list[Any]] = [header]
    for sev in SEVERITY_ORDER:
        share = counts[sev] / total if total else 0.0
        rows.append(
            [
                _pill(t, sev, 26 * mm),
                Paragraph(f"<b>{counts[sev]}</b>", st["cell"]),
                Paragraph(f"{round(share * 100)}%", st["cell"]),
                SeverityBar(share, SEVERITY_COLOURS[sev], bar_w),
            ]
        )
    rows.append(
        [
            Paragraph(_x(t("totalFindings")), st["cellBold"]),
            Paragraph(f"<b>{total}</b>", st["cell"]),
            Paragraph("100%" if total else "0%", st["cell"]),
            "",
        ]
    )
    table = Table(rows, colWidths=[30 * mm, 22 * mm, 26 * mm, bar_w + 8])
    table.setStyle(
        _table_style(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LINEBELOW", (0, 0), (-1, 0), 0.8, NAVY_900),
                ("LINEBELOW", (0, 1), (-1, -2), 0.4, SLATE_200),
                ("LINEABOVE", (0, -1), (-1, -1), 0.8, NAVY_900),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (0, -1), 0),
            ]
        )
    )
    return table


def _fix_first(t: _Texts, view: ScanView) -> list[Flowable]:
    """A "fix these first" box at the top of the executive summary: the Critical, High and Medium
    findings, worst first, so the real issues stay in view even when the score looks comfortable.
    Nothing to show (only Low/Info, or a clean scan) → no box."""
    st = _styles()
    rank = {"critical": 0, "high": 1, "medium": 2}
    priority = sorted((f for f in view.findings if f.severity in rank), key=lambda f: rank[f.severity])
    if not priority:
        return []
    rows: list[list[Any]] = [[Paragraph(f"<b>{_x(t('fixFirstHeading'))}</b>", st["label"]), ""]]
    for f in priority[:6]:
        rows.append([_pill(t, f.severity, 24 * mm), Paragraph(_x(f.title), st["cell"])])
    table = Table(rows, colWidths=[24 * mm + 6, CONTENT_W - 24 * mm - 6])
    table.setStyle(
        _table_style(
            [
                ("SPAN", (0, 0), (1, 0)),
                ("BACKGROUND", (0, 0), (-1, -1), SLATE_50),
                ("BOX", (0, 0), (-1, -1), 0.6, SLATE_200),
                ("LINEBEFORE", (0, 0), (0, -1), 4, TEAL_700),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, 0), 8),
                ("TOPPADDING", (0, 1), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -2), 4),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 8),
            ]
        )
    )
    return [Spacer(1, 8), table, Spacer(1, 2)]


def _scope_section(t: _Texts, view: ScanView) -> list[Flowable]:
    """Coverage grouped into customer-friendly areas (one row per area, not per internal check),
    then a note for any check that did not finish, then which active tests ran. Honest: an area is
    "all completed" only when every one of its checks finished."""
    st = _styles()
    grouped: dict[str, list[Any]] = {}
    for item in view.progress:
        grouped.setdefault(CHECK_GROUP.get(item.check_id, "other"), []).append(item)
    rows: list[list[Any]] = [
        [
            Paragraph(_x(t("colArea")), st["cellBold"]),
            Paragraph(_x(t("colChecks")), st["cellBold"]),
            Paragraph(_x(t("colResult")), st["cellBold"]),
        ]
    ]
    incomplete: list[Any] = []
    for group in (*REPORT_GROUPS, "other"):
        items = grouped.get(group)
        if not items:
            continue
        done = sum(1 for i in items if i.status == "done")
        incomplete += [i for i in items if i.status != "done"]
        if done == len(items):
            result = f"✓ {_x(t('coverageAll'))}"
        else:
            result = f"▲ {_x(t('coveragePartial', done=str(done), total=str(len(items))))}"
        rows.append(
            [
                Paragraph(_x(t(f"groups.{group}")), st["cell"]),
                Paragraph(str(len(items)), st["cell"]),
                Paragraph(result, st["cell"]),
            ]
        )
    table = Table(rows, colWidths=[CONTENT_W * 0.50, CONTENT_W * 0.17, CONTENT_W * 0.33], repeatRows=1)
    table.setStyle(
        _table_style(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, 0), 0.8, NAVY_900),
                ("LINEBELOW", (0, 1), (-1, -1), 0.4, SLATE_200),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, SLATE_50]),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    out: list[Flowable] = [table]
    if incomplete:
        parts = [
            f"{_x(i.name)} — {_x(t('checkSafeStop') if i.reason in SAFE_STOP_REASONS else t('checkFailed'))}"
            for i in incomplete
        ]
        out += [
            Spacer(1, 4),
            Paragraph(f"<b>{_x(t('notCoveredHeading'))}</b> " + "; ".join(parts), st["small"]),
        ]
    active_ran = [i for i in view.progress if i.check_id in ACTIVE_CHECK_IDS and i.status == "done"]
    if active_ran:
        names = ", ".join(i.name for i in active_ran)
        line = t("activeRan", names=names)
        if not any(f.check_id in ACTIVE_CHECK_IDS for f in view.findings):
            line = f"{line} {t('activeClean')}"
        out += [Spacer(1, 4), Paragraph(_x(line), st["body"])]
    if view.coverage is not None:  # how thorough the crawl was (active scans only)
        c = view.coverage
        metrics = t(
            "coverageMetrics",
            pages=str(c.pages_crawled),
            points=str(c.points_tested),
            requests=str(c.requests),
        )
        out += [Spacer(1, 4), Paragraph(_x(metrics), st["small"])]
    return out


def _references(t: _Texts, cls: Classification | None, threat: ThreatView | None) -> str:
    parts: list[str] = []
    if cls is not None:
        parts += [*cls.cwe, *cls.cves, *cls.advisories]
    if threat is not None:
        if threat.kev:
            kev = t("kev")
            if threat.ransomware:
                kev += f" ({t('ransomware')})"
            parts.append(kev)
        if threat.epss is not None:
            parts.append(t("epss", score=f"{threat.epss * 100:.1f}"))
    return " · ".join(_x(p) for p in parts)


def _height(flowables: Sequence[Flowable]) -> float:
    """The laid-out height at full width (measured on a scratch canvas, nothing is drawn)."""
    scratch = Canvas(io.BytesIO())
    return sum(
        f.wrapOn(scratch, CONTENT_W, BODY_H)[1] + f.getSpaceBefore() + f.getSpaceAfter() for f in flowables
    )


def _finding_block(t: _Texts, index: int, f: FindingView, data: ScanReportData) -> list[Flowable]:
    st = _styles()
    head = Table(
        [[_pill(t, f.severity), Paragraph(f"{index}.&nbsp;&nbsp;{_x(f.title)}", st["findingTitle"])]],
        colWidths=[24 * mm + 6, CONTENT_W - 24 * mm - 6],
    )
    head.setStyle(
        _table_style(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("BACKGROUND", (0, 0), (-1, -1), SLATE_50),
                ("LINEBEFORE", (0, 0), (0, -1), 4, SEVERITY_COLOURS[f.severity]),
                ("LEFTPADDING", (0, 0), (0, -1), 8),
                ("LEFTPADDING", (1, 0), (1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    out: list[Flowable] = [head]
    if f.status != "open":
        out.append(
            Paragraph(f"<b>{_x(t('status'))}:</b> {_x(t(f'statuses.{f.status}'))}", st["small"]),
        )
    out += [
        Paragraph(_x(t("whatsExposed")), st["fieldLabel"]),
        Paragraph(_x(f.summary), st["body"]),
        Paragraph(_x(t("whyItMatters")), st["fieldLabel"]),
        Paragraph(_x(f.why), st["body"]),
        Paragraph(_x(t("howToFix")), st["fieldLabel"]),
    ]
    steps = split_fix_steps(f.fix) or [f.fix]
    if len(steps) <= 1:
        out.append(Paragraph(_with_code(steps[0]), st["body"]))
    else:
        items: list[Any] = [ListItem(Paragraph(_with_code(s), st["body"]), leftIndent=14) for s in steps]
        out.append(
            ListFlowable(
                items,
                bulletType="1",
                bulletFormat="%s.",
                bulletFontName=SANS_BOLD,
                bulletFontSize=9,
                bulletColor=NAVY_900,
                leftIndent=14,
            )
        )
    refs = _references(t, data.references.get(f.id), data.threats.get(f.id))
    if refs:
        out += [Paragraph(_x(t("references")), st["fieldLabel"]), Paragraph(refs, st["body"])]
    if f.evidence is not None:
        kind = t(f"evidenceKinds.{f.evidence.kind}")
        out += [
            Paragraph(_x(t("evidence")), st["fieldLabel"]),
            Paragraph(
                f"<b>{_x(t('evidenceKind'))}:</b> {_x(kind)} &nbsp;·&nbsp; "
                f"<b>{_x(t('evidenceLocation'))}:</b> "
                f'<font name="{MONO}" size="8">{_x(f.evidence.location)}</font>',
                st["small"],
            ),
            Paragraph(_preformatted(f.evidence.redacted_payload), st["evidence"]),
            Paragraph(_x(t("evidenceNote")), st["small"]),
        ]
    if _height(out) <= KEEP_TOGETHER_MAX:
        return [KeepTogether(out), Spacer(1, 14)]
    # a long finding flows across pages, but its heading always stays with "what's exposed"
    lead = 3 if f.status == "open" else 4
    return [KeepTogether(out[:lead]), *out[lead:], Spacer(1, 14)]


# ---- story ----


def build_story(data: ScanReportData) -> list[Flowable]:
    """The document's flowables (the cover band itself is drawn on the canvas)."""
    register_fonts()
    t = _Texts(data.locale)
    st = _styles()
    view = data.view
    observe = view.trigger == "observe"
    scanned = view.finished_at or view.created_at
    story: list[Flowable] = []

    # cover (below the navy band)
    if observe:
        story += [observational_box(t), Spacer(1, 10)]
    scan_type = (
        f"<b>{_x(t('observeLabel'))}</b>"
        if observe
        else f'<b>{_x(t("typeFull"))}</b><br/><font size="8.5" color="#475569">{_x(t("typeFullNote"))}</font>'
    )
    story += [
        _key_values(
            [
                (t("site"), f'<font name="{MONO}">{_x(view.target_url)}</font>'),
                (t("scannedAt"), _x(_when(scanned))),
                (t("scanType"), scan_type),
                (t("scanId"), f'<font name="{MONO}" size="8.5">{view.id}</font>'),
            ]
        ),
        Spacer(1, 14),
        _tiles(t, view),
        Spacer(1, 16),
        Paragraph(_x(t("confidential")), st["small"]),
        Spacer(1, 4),
        Paragraph(_x(t("disclaimer")), st["small"]),
        NextPageTemplate("body"),
        PageBreak(),
    ]

    # executive summary
    counts = _counts(view)
    urgent = counts["critical"] + counts["high"]
    total = sum(counts.values())
    if urgent:
        risk = t("riskUrgent", count=str(urgent))
    elif total:
        risk = t("riskModerate")
    else:
        risk = t("riskClean")
    story += [Paragraph(_x(t("summaryHeading")), st["h1"])]
    if observe:
        story += [observational_box(t), Spacer(1, 8)]
    story += [
        Paragraph(_x(t("overview", host=host_of(view.target_url), date=_when(scanned))), st["body"]),
        Spacer(1, 6),
        Paragraph(f"<b>{_x(risk)}</b>", st["body"]),
    ]
    story += _fix_first(t, view)
    story += [Spacer(1, 4), Paragraph(_x(t("distributionHeading")), st["h2"])]
    if total:
        donut = SeverityDonut(counts, t("findingsWord"))
        donut.hAlign = "CENTER"
        story += [Spacer(1, 2), donut, Spacer(1, 6)]
    story += [
        _distribution(t, view),
        Paragraph(_x(t("scopeHeading")), st["h2"]),
        Paragraph(_x(t("scopeIntro", count=str(len(view.progress)))), st["body"]),
        Spacer(1, 6),
    ]
    story += _scope_section(t, view)

    # finding details
    story += [CondPageBreak(90 * mm), Paragraph(_x(t("findingsHeading")), st["h1"])]
    if not view.findings:
        story.append(Paragraph(_x(t("noFindings")), st["body"]))
    for i, f in enumerate(view.findings, start=1):
        story += _finding_block(t, i, f, data)
    return story


# ---- page decoration ----


class _NumberedCanvas(Canvas):
    """Defers every page until the end so the footer can say "page X of Y"."""

    def __init__(self, *args: Any, footer: Callable[[Canvas, int, int], None], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._pages: list[dict[str, Any]] = []
        self._footer = footer

    def showPage(self) -> None:  # noqa: N802 (reportlab's name)
        self._pages.append(dict(self.__dict__))
        self._startPage()  # type: ignore[attr-defined]  # the canvas's own page reset

    def save(self) -> None:
        total = len(self._pages)
        for number, state in enumerate(self._pages, start=1):
            self.__dict__.update(state)
            self._footer(self, number, total)
            super().showPage()
        super().save()


def _draw_footer(t: _Texts, generated: str, canv: Canvas, number: int, total: int) -> None:
    canv.saveState()
    y = 12 * mm
    canv.setStrokeColor(SLATE_200)
    canv.setLineWidth(0.6)
    canv.line(MARGIN_X, y + 9, PAGE_W - MARGIN_X, y + 9)
    canv.setFont(SANS, 7.5)
    canv.setFillColor(SLATE_600)
    canv.drawString(MARGIN_X, y, t.brand_line())
    canv.drawCentredString(PAGE_W / 2, y, t("generated", date=generated))
    canv.drawRightString(PAGE_W - MARGIN_X, y, t("page", page=str(number), total=str(total)))
    canv.restoreState()


def _draw_cover(t: _Texts, view: ScanView, canv: Canvas, _doc: BaseDocTemplate) -> None:
    canv.saveState()
    top = PAGE_H
    canv.setFillColor(NAVY_900)
    canv.rect(0, top - COVER_BAND_H, PAGE_W, COVER_BAND_H, stroke=0, fill=1)
    canv.setFillColor(TEAL_400)
    canv.rect(0, top - COVER_BAND_H - 2.2, PAGE_W, 2.2, stroke=0, fill=1)
    # logo + "Powered by HKSolutions"
    draw_mark(canv, MARGIN_X, top - 30 * mm, 15 * mm, dark=True)
    draw_wordmark(canv, MARGIN_X + 18.5 * mm, top - 22.8 * mm, 20, dark=True)
    canv.setFont(SANS, 8.5)
    canv.setFillColor(SLATE_300)
    canv.drawString(MARGIN_X + 18.5 * mm, top - 27.6 * mm, t.raw("brand.powered_by"))
    # title and host
    canv.setFont(SANS, 11)
    canv.setFillColor(TEAL_300)
    canv.drawString(MARGIN_X, top - 52 * mm, t("title"))
    host, size = _fit(host_of(view.target_url), SANS_BOLD, 30, CONTENT_W, 14)
    canv.setFont(SANS_BOLD, size)
    canv.setFillColor(colors.white)
    canv.drawString(MARGIN_X, top - 66 * mm, host)
    canv.setFont(SANS, 9.5)
    canv.setFillColor(SLATE_300)
    when = _when(view.finished_at or view.created_at)
    canv.drawString(MARGIN_X, top - 75 * mm, f"{t('scannedAt')}: {when}")
    if view.trigger == "observe":  # the label sits in the band too, so it can't be missed
        label, lsize = _fit(t("observeLabel"), SANS_BOLD, 9, CONTENT_W - 12, 6.5)
        width = pdfmetrics.stringWidth(label, SANS_BOLD, lsize) + 14
        canv.setFillColor(AMBER_50)
        canv.setStrokeColor(AMBER_700)
        canv.setLineWidth(1.2)
        canv.roundRect(MARGIN_X, top - 92 * mm, width, 7.5 * mm, 3, stroke=1, fill=1)
        canv.setFillColor(AMBER_950)
        canv.setFont(SANS_BOLD, lsize)
        canv.drawString(MARGIN_X + 7, top - 92 * mm + 2.6 * mm, label)
    canv.restoreState()


def _draw_header(t: _Texts, view: ScanView, canv: Canvas, _doc: BaseDocTemplate) -> None:
    canv.saveState()
    y = PAGE_H - 15 * mm
    draw_mark(canv, MARGIN_X, y - 2.2 * mm, 7 * mm)
    draw_wordmark(canv, MARGIN_X + 8.6 * mm, y, 11)
    right = f"{host_of(view.target_url)} · {t('title')}"
    right, size = _fit(right, SANS, 8, CONTENT_W * 0.6, 6.5)
    canv.setFont(SANS, size)
    canv.setFillColor(SLATE_600)
    canv.drawRightString(PAGE_W - MARGIN_X, y, right)
    canv.setStrokeColor(SLATE_200)
    canv.setLineWidth(0.6)
    canv.line(MARGIN_X, y - 4.5 * mm, PAGE_W - MARGIN_X, y - 4.5 * mm)
    canv.restoreState()


def render_pdf(data: ScanReportData) -> bytes:
    register_fonts()
    t = _Texts(data.locale)
    view = data.view
    buf = io.BytesIO()
    doc = BaseDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=MARGIN_X,
        rightMargin=MARGIN_X,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOTTOM,
        title=f"{t('title')}: {host_of(view.target_url)}",
        author=t.raw("brand.name"),
        subject=t.brand_line(),
        creator=t.brand_line(),
        lang=data.locale,
        initialFontName=SANS,
        initialFontSize=9.5,
    )
    body_frame = Frame(
        MARGIN_X, MARGIN_BOTTOM, CONTENT_W, PAGE_H - MARGIN_TOP - MARGIN_BOTTOM, id="body", showBoundary=0
    )
    cover_top = PAGE_H - COVER_BAND_H - 10 * mm
    cover_frame = Frame(
        MARGIN_X, MARGIN_BOTTOM, CONTENT_W, cover_top - MARGIN_BOTTOM, id="cover", showBoundary=0
    )
    doc.addPageTemplates(
        [
            PageTemplate(id="cover", frames=[cover_frame], onPage=partial(_draw_cover, t, view)),
            PageTemplate(id="body", frames=[body_frame], onPage=partial(_draw_header, t, view)),
        ]
    )
    footer = partial(_draw_footer, t, _when(data.generated_at))
    with _RENDER_LOCK:
        doc.build(build_story(data), canvasmaker=partial(_NumberedCanvas, footer=footer))
    return buf.getvalue()
