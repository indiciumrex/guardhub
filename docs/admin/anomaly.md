# Anomaly detection skeleton (§C): off until real traffic

Code: `apps/api/guardhub_api/anomaly/` (`detector.py` the interface, `registry.py`,
`reference.py` the reference detector, `service.py`, `router.py`), the platform setting
`flags.anomaly_detection`, and the status card on `/admin/audit` (Audit & monitoring).

**Status: off. Gerçek trafik gerektirir — it requires real traffic.** Anomaly detection means
"this is unusual for GuardHub". Before GuardHub has real customers scanning real sites for weeks,
there is no "usual" to compare with: any detector would be tuned on test or lab traffic and
would either stay silent or cry wolf. So the skeleton exists, is tested, and does nothing in
production.

## What exists

- **Interface** (`detector.py`): a `Detector` has a `name`, the `inputs` it reads and
  `evaluate(window) -> list[Signal]`. A `Window` is consecutive UTC days of real traffic
  (finished and failed scans per day). A detector is a pure function: no I/O, no clock, no
  randomness, no learned state; the same window always gives the same signals, and each signal
  carries the numbers behind it.
- **Registry** (`registry.py`): one registered detector. Registered is not enabled:
  `enabled(setting_on, sufficient)` returns no detector unless both are true. With the defaults,
  **zero detectors are enabled in production** (a unit test checks this).
- **Reference detector** (`reference.py`, `scan_failure_spike`): yesterday's scan failure rate
  against the 28 days before it. Needs ≥ 20 finished scans yesterday and ≥ 14 baseline days with
  scans; signals when the rate exceeds the pooled baseline rate + max(10 points, 3 × the standard
  deviation of the daily baseline rates). Plain arithmetic.
- **Status** (`GET /api/v1/admin/anomaly/status`, permission `audit.read`): the state, the
  setting, the data-sufficiency numbers, the registered detectors (running or not) and, only
  when on, the signals computed on that request. Nothing is stored, nothing alerts or e-mails.

## When it runs

All three must hold:

1. The platform setting `flags.anomaly_detection` is on (default **off**; configuration screen,
   `config.manage`, audited like every setting).
2. The first real scan is at least **30 days** old.
3. At least **300 real scans** finished in the last 30 days.

Real traffic = scans started by customer accounts and public scans without an account. Scans
started by admin accounts (owner active tests, observe scans, lab and accuracy runs) never
count. States: `off` (setting off), `insufficient_data` (setting on, data short; the card says
"not enough real traffic yet"), `on`.

## What turning it on would require

- Real traffic first: the thresholds above, measured, not assumed. Raise them if 300 scans a
  month turns out to be too noisy.
- Review the reference detector's numbers against that traffic (false positives over a few
  weeks with the setting on, signals only on the status card).
- Decide where a signal goes (an ops alert rule in `opsalerts`, e-mail) and who acts on it;
  today a signal is only shown.
- Any new detector: added to the registry with tests, deterministic, explainable, and listed
  here.

## Deliberately not built

- **No heavy ML**: no models, no training, no ML libraries (a unit test rejects imports such as
  numpy, scipy, sklearn, torch, pandas or `random` in the package). Learning from traffic needs
  traffic; it can be considered once months of real data exist.
- **No synthetic or fake data** in any production path. Fixture windows exist only in unit tests.
- No scheduler, no stored signals, no alerting, no customer-facing view.
- Nothing here touches active-test safety (§9.2 ownership proof, active-test locks, kill switch),
  the observe-scan boundary or billing.
