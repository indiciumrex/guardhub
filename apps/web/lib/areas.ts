/**
 * The signed-in app's areas (presentation only). Every page and every menu item belongs to one
 * area, and the area picks a quiet accent (globals.css `[data-area]`): the page header band, the
 * 3 px edge of the current menu item and the area icons. The accent is never the only signal:
 * the menu item keeps aria-current, a bar and a filled background, and the area is named in text.
 */

export const AREAS = ["scan", "verify", "reports", "billing", "security", "account"] as const;
export type Area = (typeof AREAS)[number];

/** Most specific prefix first; the first match wins. */
const RULES: [string, Area][] = [
  // Customer panel
  ["/account/new-scan", "scan"],
  ["/account/claim", "verify"],
  ["/account/scans", "reports"],
  ["/account/projects", "scan"],
  ["/account/plan", "billing"],
  ["/account/security", "security"],
  ["/account/github", "account"],
  ["/account/notifications", "account"],
  ["/account/admin-invite", "account"],
  // Admin console
  ["/admin/scans", "scan"],
  ["/admin/findings", "scan"],
  ["/admin/observe", "scan"],
  ["/admin/modules", "scan"],
  ["/admin/sites", "verify"],
  ["/admin/trusted-domains", "verify"],
  ["/admin/reports", "reports"],
  ["/admin/billing", "billing"],
  ["/admin/cost", "billing"],
  ["/admin/risk", "security"],
  ["/admin/alerts", "security"],
  ["/admin/audit", "security"],
  ["/admin/system", "verify"],
  ["/admin/legal", "reports"],
  ["/admin/customers", "account"],
  ["/admin/support", "account"],
  ["/admin/users", "account"],
  ["/admin/config", "account"],
  ["/admin/integrations", "account"],
];

export function areaOf(pathname: string): Area {
  for (const [prefix, area] of RULES) {
    if (pathname === prefix || pathname.startsWith(`${prefix}/`)) return area;
  }
  // The overviews: the customer's projects and scans, the console's dashboard.
  return pathname.startsWith("/admin") ? "account" : "scan";
}
