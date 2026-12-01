"""Cost & resource visibility per customer, scan and module (GUARDHUB_STANDARDS §19,
docs/admin/cost.md).

Only metrics GuardHub already records: scan rows (timestamps, status, checks), findings, and the
active-test request log. Nothing is estimated silently: a figure that is not recorded is reported
as not recorded. Money appears only when an admin has set unit prices, and it is an internal
resource estimate, never customer billing.
"""
