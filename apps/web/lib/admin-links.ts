/**
 * Where the admin console's quick actions and safety strip point. One place, so a later page
 * (e.g. /admin/customers) is switched here and nowhere else.
 */

/** The scan start flow admins use (the same one the start guide points to). */
export const ADMIN_NEW_SCAN_HREF = "/account/new-scan";

/** "Manage customers": the customer (tenant) list, docs/admin/tenants.md. */
export const ADMIN_CUSTOMERS_HREF = "/admin/customers";

export const ADMIN_FINDINGS_HREF = "/admin/findings";

/** The full safety controls: active-testing locks and the kill switch. */
export const ADMIN_SAFETY_HREF = "/admin/scans#active-h";
