# Scan PDF report

A finished scan's report as a PDF the customer can send to their own client. One click on
**Download PDF report** on the scan page (`/account/scans/{id}`); the file arrives as
`guardhub-report-<host>-<yyyy-mm-dd>.pdf` (the scan's date, UTC).

## What is in it

- **Cover.** The GuardHub logo with "Powered by HKSolutions", the scanned site (origin), the scan
  date and time (UTC), the scan type, the scan id, and three figures: security score (with its
  rating), total findings, critical + high. The rating reflects the worst severity present, not
  the number alone: a comfortable score never reads "Looking good" while a real Medium (e.g.
  broken SPF, no HTTPS redirect) is open — Medium → "Needs attention", any High/Critical → "At
  risk". The numeric score itself stays the deterministic catalog score.
- **Executive summary.** One overall risk sentence; a **Fix these first** box listing the
  Critical, High and Medium findings (worst first) so they stay in view under a comfortable score;
  the findings by severity (critical, high, medium, low, info) as a doughnut chart with the same
  figures as a table (a bar per severity); and the **scope** grouped into customer-friendly areas
  (TLS & certificate, Headers & cookies, E-mail & DNS, Exposed files & panels, JavaScript &
  content, Active tests, Code & dependencies) rather than one row per internal check — each area
  marked all completed or partly covered, with any check that did not finish named below, and a
  line naming which active tests ran (and that none found an issue, when that is so). For an active
  scan, a **scan-coverage** line reports how thorough the crawl was — pages crawled, parameters
  tested and requests sent; passive scans (which do not crawl) omit it.
- **Finding details.** For each finding: severity, title, what's exposed, why it matters, the
  fix steps, references (CWE from the taxonomy; CVE/GHSA ids the scanner reported; CISA KEV and
  EPSS from the threat-intel cache when present) and the evidence.
- **Footer on every page.** "GuardHub · Powered by HKSolutions", when the file was generated
  (UTC) and "page X of Y".

**Observational scans** (super-admin observe-only scans, no ownership proof) carry the label
"Observational scan — passive observation only, no active testing was performed" on the cover
and again in the executive summary, with the same explanation the scan page shows. A full scan
never carries it.

## Language

English or Turkish: the page's language (`?locale=`), else the account's language, else the
browser's. Any other language gets English. Finding texts are the curated catalog texts
(`packages/shared/i18n/<locale>/checks.json`), the report's own texts are under `scanReport` in
`notifications.json`, so the scan page and the PDF always say the same thing.

## Safety

- `GET /api/v1/scans/{scan_id}/report.pdf`: a full (two-factor) session, the customer's own RLS
  context and the owner check of the scan page. Another customer's scan is a 404, no session a
  401, a scan that has not finished a 409. 30 exports per user per hour.
- Read-only. Nothing about ownership proofs, active tests, the observe boundary, egress or the
  kill switch changes.
- Evidence is exactly what the scan page shows: the payload the scanner masked before it was
  stored (no full secret, cookie, token, Authorization header or response body).
- Every text is escaped before it reaches the PDF layout, so a finding can't inject markup.
- Every export is audited: `scan.report_exported` (target: scan id; format, locale, number of
  findings, observe). The response is `Content-Disposition: attachment` and `Cache-Control:
  no-store`.
- Offline: rendered with reportlab in the API process, no network. The font is DejaVu Sans
  (Bitstream Vera licence with public-domain DejaVu changes; `apps/api/guardhub_api/reports/fonts/LICENSE`),
  embedded in the PDF, because the PDF base fonts can't draw Turkish letters.

The admin scan page (`/admin/scans/{id}`) has no PDF button: it shows the scan's lifecycle,
ownership proof and score breakdown, not the findings and evidence, and an admin context is not
the scan's owner. The customer's own report stays the customer's.
