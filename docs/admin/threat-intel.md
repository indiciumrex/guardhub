# Threat intel on CVE findings: CISA KEV + FIRST EPSS (§18)

Code: `apps/scanner/internal/intel` (fetch), `apps/api/guardhub_api/intel/service.py` (read),
`apps/web/components/admin/ThreatIntel.tsx` (badges), `ThreatIntelStatus.tsx` (status line).

Findings that carry CVE ids (`dependency_vulns`, `js_libraries`: the ids come from the scanner's
advisory params, `findings/taxonomy.py`) get two public signals:

| Source | What it says | Shown as |
|---|---|---|
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV) | attackers are exploiting this CVE in the wild; date added, remediation due date, known ransomware use | "Known exploited (KEV)" badge (icon + words), "In CISA KEV since …", "Used in ransomware campaigns" |
| [FIRST EPSS](https://www.first.org/epss/) | estimated probability (0–1) that the CVE is exploited in the next 30 days, and its percentile among all scored CVEs | "EPSS 0.97 (99th pct)" |

A finding with several CVEs shows the worst: KEV if any CVE is listed, the highest EPSS score.
GuardHub's own severity and score are **not** changed by these signals; they help prioritise.

Where: admin `/admin/findings` (the `threat` field of `GET /api/v1/admin/findings`) and a status
line on `/admin/modules` (`GET /api/v1/admin/intel/status`). Customers do not see it yet: no
customer finding view carries CVE ids today.

## Air gap unchanged

The API and api-worker stay air-gapped (internal network; the egress proxy still allows only
GitHub, `EGRESS_PROXY_ALLOW` is unchanged). The **scanner**, which has internet egress by design,
downloads the feeds into Redis; the API only reads Redis.

```
scanner ──GET──▶ www.cisa.gov (KEV JSON)          ──▶ Redis gh:intel:kev
          (fallback: CISA's GitHub mirror, raw.githubusercontent.com/cisagov/kev-data)
scanner ──GET──▶ api.first.org/data/v1/epss?cve=… ──▶ Redis gh:intel:epss
API (ingest) ──SADD──▶ Redis gh:intel:cves ◀── scanner reads which CVEs to score
API (admin views) ◀── GET gh:intel:kev / gh:intel:epss (5-minute in-process cache)
```

The scanner uses the same dial guard as its OSV lookups (no private/internal addresses).

## What is sent

- **KEV:** nothing. A plain GET of the public catalogue. www.cisa.gov's CDN answers 403 to some
  hosting ranges (it does to GuardHub's production host), so when it refuses, the scanner reads
  CISA's own copy at github.com/cisagov/kev-data. Both copies go through the same validation;
  `gh:intel:kev` records which one was used in `source`.
- **EPSS:** only CVE identifiers (public ids such as `CVE-2021-44228`), at most 100 per request,
  one request every 1.5 s, at most 5000 ids per refresh. Never a customer, site, URL, project,
  finding, package version or anything else about a customer.
- User-Agent: the generic `GuardHub-intel`. No API key, no account.

The set of ids is `gh:intel:cves`: the API adds a scan's CVE ids when the completed scan is
ingested (`scans/ingest.py`) and when the admin findings view lists findings (this also picks up
findings stored before threat intel existed). Invalid strings are never added or sent.

## Refresh, size limits, staleness

- First refresh ~2 minutes after the scanner starts, then every `SCANNER_INTEL_INTERVAL`
  (default `12h`, minimum `1h`) with ±10 % jitter. After a failure: retry after 5 min, doubling
  up to the interval.
- `SCANNER_INTEL_ENABLED=false` turns the refresher off (default on). The URLs are fixed.
- KEV: 60 s timeout, 10 MB cap, shape validated (catalogue version, release date, ≥100 valid CVE
  entries); a bad or truncated download never replaces the stored copy.
- EPSS: 60 s timeout per request, 1 MB cap per page, scores must be within 0–1; any failed page
  aborts the refresh and the previous scores stay.
- Both keys expire **7 days** after the last good refresh, so a broken refresher ends in "not
  fetched yet" rather than old data presented as current.
- The admin status reports each feed as **fresh**, **stale** (last fetch older than 48 h) or
  **never** (key missing), plus the KEV catalogue version, entry counts and the tracked-CVE count.
  Several scanners refresh independently; the last writer wins (same public data).

## Redis keys (shared contract: keep the scanner and the API in sync)

| Key | Type | Content |
|---|---|---|
| `gh:intel:kev` | string (JSON), TTL 7 d | `{catalog_version, date_released, fetched_at, count, vulns: {CVE: {date_added, due_date, ransomware, vendor, product, name}}}` |
| `gh:intel:epss` | string (JSON), TTL 7 d | `{fetched_at, count, scores: {CVE: {epss, percentile, date}}}` |
| `gh:intel:cves` | set | CVE ids seen in findings (written by the API) |

## Troubleshooting

- Status "never" for both: the scanner is not running, `SCANNER_INTEL_ENABLED=false`, or the
  scanner cannot reach the feeds (look for `threat intel refresh failed` in the scanner log).
- EPSS "fresh" with count 0: no CVE findings yet (nothing to score, no request was made).
- A new CVE finding shows no EPSS score yet: its id is scored at the next refresh (up to 12 h).
