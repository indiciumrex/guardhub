import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ADMIN_NAV, currentItem, visibleNav } from "./admin-nav";

const items = ADMIN_NAV.flatMap((g) => g.items);
const at = (path: string, search = "", hash = "") =>
  currentItem(items, path, search, hash)?.key ?? null;

describe("admin navigation", () => {
  it("only links to pages that exist", () => {
    for (const item of items) {
      const path = item.href.split(/[#?]/)[0] ?? "";
      expect(existsSync(join(process.cwd(), "app", path, "page.tsx")), item.href).toBe(true);
    }
  });

  it("marks exactly the section, filter or page that is open", () => {
    expect(at("/admin")).toBe("overview");
    expect(at("/admin/customers/abc")).toBe("accounts");
    expect(at("/admin/modules")).toBe("moduleCenter");
    expect(at("/admin/modules/status")).toBe("moduleStatus");
    expect(at("/admin/billing")).toBe("payments");
    expect(at("/admin/billing", "", "#plans-h")).toBe("plans");
    expect(at("/admin/scans/abc")).toBe("history");
    expect(at("/admin/scans", "", "#backpressure-h")).toBe("queue");
    expect(at("/admin/findings")).toBe("allFindings");
    expect(at("/admin/findings", "?severity=high")).toBe("severity");
    expect(at("/admin/unknown")).toBeNull();
  });

  it("hides what needs a permission or the super-admin role", () => {
    const keys = (p: string[], s: boolean) =>
      visibleNav(p, s).flatMap((g) => g.items.map((i) => i.key));
    expect(keys([], false)).not.toContain("planAssign");
    expect(keys([], false)).not.toContain("observe");
    expect(keys(["plans.assign"], true)).toEqual(items.map((i) => i.key));
  });
});
