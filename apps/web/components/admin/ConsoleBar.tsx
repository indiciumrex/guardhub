/**
 * The console header bar, on every admin page: a compact, read-only safety strip (kill switch,
 * active testing, the four active-test locks, OOB/SSRF) that links to the full controls, and the
 * quick actions (new scan, manage customers, findings). It only shows the state AppShell already
 * read from GET /admin/orchestration; it changes nothing. A missing source shows "unknown",
 * never "fine".
 */
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import type { Safety } from "@/components/layout/AppNav";
import { StatusBadge, type Tone } from "@/components/ui/Badge";
import { ButtonLink } from "@/components/ui/Button";
import {
  ADMIN_CUSTOMERS_HREF,
  ADMIN_FINDINGS_HREF,
  ADMIN_NEW_SCAN_HREF,
  ADMIN_SAFETY_HREF,
} from "@/lib/admin-links";

/** Locks still closed out of the four (founder approval, scanner switch, modules, kill switch). */
export function closedLocks(s: Safety): number | null {
  const parts = [s.approved, s.scannerSwitch, s.modulesOn, s.killEngaged];
  if (parts.some((v) => v === null || v === undefined)) return null;
  return [!s.approved, s.scannerSwitch !== "on", s.modulesOn === 0, s.killEngaged].filter(Boolean)
    .length;
}

function Item({ label, tone, value }: { label: string; tone: Tone; value: string }) {
  return (
    <li className="flex items-center gap-2">
      <span className="gh-muted text-xs font-medium">{label}</span>
      <StatusBadge tone={tone}>{value}</StatusBadge>
    </li>
  );
}

export async function ConsoleBar({ safety }: { safety: Safety | null }) {
  const t = await getTranslations("adminCenter.consoleBar");
  const tn = await getTranslations("appNav");
  const s: Safety = safety ?? { killEngaged: null, activeOn: null };
  const closed = closedLocks(s);

  return (
    <div className="gh-panel flex flex-col gap-3 px-4 py-3 print:hidden 2xl:flex-row 2xl:items-center 2xl:justify-between">
      <section aria-labelledby="console-safety-h" className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <h2 id="console-safety-h" className="gh-eyebrow">
            {t("safetyTitle")}
          </h2>
          <ul className="flex flex-wrap items-center gap-x-5 gap-y-2">
            {s.killEngaged === null ? (
              <Item label={t("killSwitch")} tone="warn" value={tn("unknown")} />
            ) : s.killEngaged ? (
              <Item label={t("killSwitch")} tone="crit" value={tn("engaged")} />
            ) : (
              <Item label={t("killSwitch")} tone="ok" value={tn("armed")} />
            )}
            {s.activeOn === null ? (
              <Item label={t("activeTesting")} tone="warn" value={tn("unknown")} />
            ) : (
              <Item
                label={t("activeTesting")}
                tone={s.activeOn ? "warn" : "locked"}
                value={s.activeOn ? tn("on") : tn("off")}
              />
            )}
            {closed === null ? (
              <Item label={t("locks")} tone="warn" value={tn("unknown")} />
            ) : (
              <Item
                label={t("locks")}
                tone={closed ? "locked" : "warn"}
                value={t("locksClosed", { closed })}
              />
            )}
            {s.oobConfigured === null || s.oobConfigured === undefined ? (
              <Item label={t("oob")} tone="warn" value={tn("unknown")} />
            ) : (
              <Item
                label={t("oob")}
                tone={s.oobConfigured ? "info" : "locked"}
                value={s.oobConfigured ? t("oobOn") : t("oobOff")}
              />
            )}
          </ul>
          <Link href={ADMIN_SAFETY_HREF} className="gh-link text-xs">
            {t("controls")}
          </Link>
        </div>
      </section>
      <section aria-label={t("quickActions")} className="flex flex-wrap gap-2">
        <ButtonLink href={ADMIN_NEW_SCAN_HREF} variant="primary" size="sm">
          {t("newScan")}
        </ButtonLink>
        <ButtonLink href={ADMIN_CUSTOMERS_HREF} variant="secondary" size="sm">
          {t("customers")}
        </ButtonLink>
        <ButtonLink href={ADMIN_FINDINGS_HREF} variant="secondary" size="sm">
          {t("findings")}
        </ButtonLink>
      </section>
    </div>
  );
}
