/**
 * The admin console's grouped navigation (presentation only): the sidebar, the top bar's title and
 * the "go to page" search all read this one list. It decides nothing about access: every page and
 * every API route checks the admin's permissions itself.
 */

export interface AdminNavItem {
  /** Label key in `adminShell.items`. */
  key: string;
  href: string;
  icon: AdminNavIcon;
  /** Shown only with this permission (GET /admin/me), when the target panel needs it. */
  permission?: string;
  superAdminOnly?: boolean;
}

export type AdminNavIcon =
  | "home"
  | "users"
  | "tag"
  | "verified"
  | "globe"
  | "help"
  | "grid"
  | "sliders"
  | "queue"
  | "history"
  | "eye"
  | "alert"
  | "bars"
  | "shield"
  | "file"
  | "layers"
  | "repeat"
  | "card"
  | "coins"
  | "rocket"
  | "log"
  | "bell"
  | "scale"
  | "plug"
  | "lock"
  | "gear";

export const ADMIN_NAV: readonly { key: string; items: readonly AdminNavItem[] }[] = [
  { key: "general", items: [{ key: "overview", href: "/admin", icon: "home" }] },
  {
    key: "customers",
    items: [
      { key: "accounts", href: "/admin/customers", icon: "users" },
      {
        key: "planAssign",
        href: "/admin/billing#assign-h",
        icon: "tag",
        permission: "plans.assign",
      },
      { key: "verifications", href: "/admin/sites", icon: "verified" },
      { key: "trustedDomains", href: "/admin/trusted-domains", icon: "globe" },
      { key: "support", href: "/admin/support", icon: "help" },
    ],
  },
  {
    key: "scanning",
    items: [
      { key: "moduleStatus", href: "/admin/modules/status", icon: "grid" },
      { key: "moduleCenter", href: "/admin/modules", icon: "sliders" },
      { key: "queue", href: "/admin/scans#backpressure-h", icon: "queue" },
      { key: "history", href: "/admin/scans#lifecycle-h", icon: "history" },
      { key: "observe", href: "/admin/observe", icon: "eye", superAdminOnly: true },
    ],
  },
  {
    key: "findings",
    items: [
      { key: "allFindings", href: "/admin/findings", icon: "alert" },
      { key: "severity", href: "/admin/findings?severity=critical", icon: "bars" },
      { key: "risk", href: "/admin/risk", icon: "shield" },
      { key: "reports", href: "/admin/reports", icon: "file" },
    ],
  },
  {
    key: "billing",
    items: [
      { key: "plans", href: "/admin/billing#plans-h", icon: "layers" },
      { key: "subscriptions", href: "/admin/billing#subs-h", icon: "repeat" },
      { key: "payments", href: "/admin/billing#charging-h", icon: "card" },
      { key: "cost", href: "/admin/cost", icon: "coins" },
    ],
  },
  {
    key: "system",
    items: [
      { key: "deploys", href: "/admin/system", icon: "rocket" },
      { key: "audit", href: "/admin/audit", icon: "log" },
      { key: "alerts", href: "/admin/alerts", icon: "bell" },
      { key: "legal", href: "/admin/legal", icon: "scale" },
      { key: "integrations", href: "/admin/integrations", icon: "plug" },
      { key: "users", href: "/admin/users", icon: "lock" },
      { key: "settings", href: "/admin/config", icon: "gear" },
    ],
  },
];

/** The groups this admin sees. */
export function visibleNav(permissions: readonly string[], superAdmin: boolean) {
  return ADMIN_NAV.map((g) => ({
    key: g.key,
    items: g.items.filter(
      (i) =>
        (!i.permission || permissions.includes(i.permission)) && (!i.superAdminOnly || superAdmin),
    ),
  }));
}

/**
 * The one current item. Several items open the same page at different sections, so the most exact
 * match wins: section or severity filter, then the page itself, then the closest parent page.
 * On a page whose items are all sections, its topmost section is current until another is chosen.
 */
export function currentItem(
  items: readonly AdminNavItem[],
  pathname: string,
  search: string,
  hash: string,
): AdminNavItem | null {
  let best: AdminNavItem | null = null;
  let bestScore = 0;
  for (const item of items) {
    const [beforeHash = "", itemHash = ""] = item.href.split("#");
    const [path = "", itemQuery = ""] = beforeHash.split("?");
    const exact = pathname === path;
    const below = path !== "/admin" && pathname.startsWith(`${path}/`);
    if (!exact && !below) continue;
    let score = path.length * 10;
    if (itemQuery) {
      if (!exact || !new URLSearchParams(search).get("severity")) continue;
      score += 2;
    } else if (itemHash) {
      if (exact && hash === `#${itemHash}`) score += 3;
      else if (itemHash === "charging-h" || itemHash === "lifecycle-h") score += 1;
    }
    if (score > bestScore) {
      best = item;
      bestScore = score;
    }
  }
  return best;
}
