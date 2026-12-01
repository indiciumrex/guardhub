# Risk engine, policy engine and SLA (§A, §E, §F)

Code: `apps/api/guardhub_api/risk/` (`engine.py`, `policy.py`, `sla.py`, `dedup.py`,
`assess.py`, `service.py`), migration `0034_risk_policy_sla.py`, web `/admin/risk` and the
priority column on `/admin/findings`.

Everything here is **deterministic and explainable**: the same finding facts, settings and time
always give the same priority, rules and SLA status, and every result carries the factors, rules
and dates that produced it. No ML, no estimates, no data GuardHub did not observe.

It is the **admin's** prioritisation. It never changes a finding's severity, the 0-100 security
score, or anything a customer sees. Customer-facing views: none.

## Priority score and band

For each finding group (fingerprint, see [admin-center.md](../admin-center.md)) the engine adds
the points of six factors and clamps the sum to 0-100. Each factor returns
`(name, value, points, reason)`; the console shows them under **Why this priority**.

### Weights

The weights are code (`risk/engine.py`), not configuration: changing one is a reviewed change
that also updates this table (a unit test checks that every row is listed here).

| Factor | Value | Points |
|---|---|---|
| CVSS base | `indicative` (the taxonomy's indicative CVSS v3.1 base score) | CVSS × 5, rounded half up (0-50) |
| CVSS base, no indicative score: GuardHub severity as CVSS | `severity:critical` = 9.5 | 48 |
| | `severity:high` = 7.5 | 38 |
| | `severity:medium` = 5.0 | 25 |
| | `severity:low` = 2.5 | 13 |
| | `severity:info` = 0.0 | 0 |
| Asset criticality (per project, set by an admin; default medium) | `low` | −10 |
| | `medium` | 0 |
| | `high` | +8 |
| | `critical` | +15 |
| Verification | `active_proof` (an `active_*` check demonstrated it) | +15 |
| | `evidence` (passive, with captured evidence) | +5 |
| | `indicative` (no evidence) | 0 |
| Internet exposure | `internet` (a public web target) | +10 |
| | `repository` (a repository project, or a `dependency_vulns` / `repo_secrets` finding) | 0 |
| Threat context ([threat-intel.md](threat-intel.md)) | `kev` (CISA KEV listed) | +20 |
| | `ransomware` (CISA: known ransomware use) | +5 |
| | `epss>=0.95` (EPSS percentile) | +10 |
| | `epss>=0.80` | +6 |
| | `epss>=0.50` | +3 |
| Triage | `accepted` (accepted risk: shown, deprioritised) | −25 |
| | `false_positive` | excluded: no score, no band, no SLA |
| | new, verified, resolved | 0 |

A scan without a project (a one-off scan) counts as a `medium` asset on the `internet`.

### Bands

| Band | Score |
|---|---|
| P1 | ≥ 70 |
| P2 | ≥ 50 |
| P3 | ≥ 35 |
| P4 | below 35 |

Policy rules can then **raise** the band (never lower it): see below.

### Worked examples

1. **Confirmed SQL injection on a public site** (`active_sqli`, indicative CVSS 9.8, medium
   asset): 49 (CVSS) + 0 (medium) + 15 (active proof) + 10 (internet) + 0 (no threat intel) +
   0 (new) = **74 → P1**. Rule `confirmed_high_p1` also fires (P1 floor). SLA: 7 days.
2. **Missing HSTS** (`security_headers/hsts_missing`, CVSS 3.7, evidence, medium asset):
   19 + 0 + 5 + 10 = **34 → P4**. SLA: 180 days.
3. **Vulnerable dependency in a repository, KEV-listed, ransomware, EPSS percentile 0.97**
   (`dependency_vulns`, CVSS 7.3): 37 + 0 + 0 (indicative) + 0 (repository) + 20 (KEV) +
   5 (ransomware) + 10 (EPSS) = **72 → P1**. Rules `kev_p1` (P1, escalate) and
   `ransomware_sla` (SLA 3 days, escalate) fire: the SLA is **3 days**, the strictest.
4. **Same dependency, accepted risk 10 days ago** with the KEV listing: 37 + 20 − 25 = 32 →
   **P4**, and no policy rule applies while the acceptance stands; SLA: not applicable. After
   90 days the default `accepted_risk_expiry` rule **re-opens** it: it is scored like a new
   finding again (57 → P2), and `kev_p1` raises it to **P1**.
5. **Debug console exposed on a critical asset** (`open_admin/debug_console_exposed`, CVSS 9.8,
   high severity, evidence): 49 + 15 + 5 + 10 = 79 → P1; `critical_asset_high_p1` fires too.

## Cross-check deduplication

Findings are already grouped by fingerprint. On top of that, two **different checks** reporting
the **same weakness at the same place** within a target are grouped (`risk/dedup.py`):

- key: target origin + the primary CWE (the first CWE of the finding kind) + the normalised
  location (lower-case scheme and host, no default port, no query or fragment, no trailing slash;
  no location = the target itself);
- the **primary** is the most urgent member: band, then score, then the strongest verification,
  then the fingerprint (so ties are deterministic);
- every member from another check becomes a **duplicate** of the primary, with the reason;
  members from the primary's own check stay on their own;
- findings without a CWE and false positives are never grouped.

Nothing is hidden: duplicates keep their own row, score and SLA and are listed under the primary.
The SLA summary counts primaries only and shows how many duplicates it left out.

## Policy engine

A rule is `id`, `conditions` (1-5, **all** must hold), `effect`, `enabled`. Conditions come
from a fixed vocabulary; each is a small function in `risk/policy.py`. The admin can only choose
a kind and, where the kind takes one, a value from a closed list or a bounded number. **Nothing is
ever evaluated as code or as an expression**; unknown kinds, values or extra fields are refused
(422).

| Condition | Value | Holds when |
|---|---|---|
| `kev_listed` | – | a CVE of the finding is in CISA KEV |
| `ransomware_linked` | – | CISA lists known ransomware use |
| `epss_percentile_at_least` | 0-1 | the EPSS percentile is at least the value |
| `severity_at_least` | critical, high, medium, low, info | GuardHub severity is at least the value |
| `asset_criticality_at_least` | low, medium, high, critical | the project's criticality is at least the value |
| `secret_exposed` | – | `repo_secrets`, `js_secrets` or `exposed_env` (test-mode keys excluded) |
| `active_proof` | – | an `active_*` check confirmed it |
| `internet_exposed` | – | a public web target |
| `accepted_risk_older_than_days` | 1-3650 | an accepted risk whose acceptance is at least N days old |

| Effect | Value |
|---|---|
| `min_band` | P1-P4: the band is raised to at least this |
| `sla_days` | 1-730: the SLA is tightened to this (the strictest wins; never loosened) |
| `flag` | `escalate`, or `reopen` (only with `accepted_risk_older_than_days`, alone) |

Evaluation order per finding group:

1. the `reopen` rules on the stored triage (an expired acceptance re-opens the finding);
2. the risk engine on the effective triage;
3. every other enabled rule, except for false positives and accepted risks still in force;
4. the SLA on the final band.

The result lists every fired rule with one reason per condition (e.g. `asset criticality critical
at least critical: yes`, `severity high at least high: yes`).

### Defaults (used until an admin saves a policy)

| Rule | Conditions | Effect |
|---|---|---|
| `kev_p1` | `kev_listed` | at least P1, escalate |
| `secrets_p1` | `secret_exposed` | at least P1 |
| `critical_asset_high_p1` | `asset_criticality_at_least critical` + `severity_at_least high` | at least P1 |
| `confirmed_high_p1` | `active_proof` + `severity_at_least high` | at least P1 |
| `ransomware_sla` | `ransomware_linked` | SLA 3 days, escalate |
| `epss_top5_p2` | `epss_percentile_at_least 0.95` | at least P2 |
| `accepted_risk_expiry` | `accepted_risk_older_than_days 90` | re-open |

Plus **accepted risk requires a reason** (on by default): `PUT /admin/findings/{fp}/triage` with
`accepted` and a note shorter than 3 characters answers 422 `accepted_risk_reason_required`.

The acceptance time is `finding_triage.updated_at`; the expiry is a rule, so changing N applies
to every accepted risk at once. Re-opening is computed, not written: the stored triage stays
`accepted` (shown as re-opened) until an admin triages it again.

## SLA

| Band | Default days |
|---|---|
| P1 | 7 |
| P2 | 30 |
| P3 | 90 |
| P4 | 180 |

- The clock starts at the group's **first seen** (the first scan that reported the fingerprint).
- Due = first seen + days (the band's days, or a stricter `sla_days` from a fired rule).
- Status:
  - **met**: resolved on or before the due time;
  - **breached**: past due while open, or resolved after the due time;
  - **due soon**: open, at most 20% of the window left;
  - **on track**: open, more than 20% left;
  - **not applicable**: false positive, or an accepted risk that has not expired.
- Resolved = triage `resolved` (at the triage time), or the finding's latest row `fixed` (at its
  last seen).
- Days are editable per band (1-730, P1 ≤ P2 ≤ P3 ≤ P4). The 20% threshold is code.

## API and permissions

| Route | Permission | |
|---|---|---|
| `GET /admin/findings` | `findings.view` | each row now has `risk` (priority, factors, rules, duplicates, SLA) |
| `GET /admin/risk/findings?band=&sla=&include_excluded=` | `findings.view` | most urgent first |
| `GET /admin/risk/summary` | `findings.view` | SLA counts per status and band, open breached / due-soon items |
| `GET /admin/risk/settings` | `findings.view` | policy, SLA days, defaults, weights, vocabulary |
| `PUT /admin/risk/policy` | `config.manage` | audited `policy.updated` (rules added, removed, changed) |
| `PUT /admin/risk/sla` | `config.manage` | audited `sla.updated` (days before and after) |
| `GET /admin/risk/assets?criticality=` | `findings.view` | projects with their criticality |
| `PUT /admin/projects/{id}/criticality` | `findings.triage` | audited `project.criticality` |

Asset criticality needs `findings.triage`, not `tenants.manage`: it is a risk judgement about the
asset, made by the people who triage findings (security admins), and it changes no customer data
the customer can see. The weights are not editable through the API.

Storage: `projects.asset_criticality` (CHECK low/medium/high/critical, default medium; a
database trigger lets it change only in an admin or system context) and `risk_settings`
(`policy`, `sla`; admin/system only by RLS). A stored value that no longer validates falls back
to the defaults (logged), never an error page.

The assessment covers the newest 5000 finding groups per request (`MAX_GROUPS`); the summary says
when that cap was reached.
