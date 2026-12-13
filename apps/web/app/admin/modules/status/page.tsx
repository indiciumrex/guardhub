/**
 * Modules & status (read-only, every admin): one row per module with its state (live / off /
 * planned), plan tier, scope, last lab gate (precision, recall, false positives) and the findings
 * it alone reports; a changelog; and a summary strip. Nothing on this page is written by hand:
 * GET /admin/modules/status reads the module registry, the committed lab scorecards, check-ids.json
 * (single-owner rule), the migrations and the audit trail, and its summary is GET /public/plans'
 * own function, so this page and the landing page always show the same count.
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import {
  HashId,
  PageHeader,
  Panel,
  Section,
  Stat,
  StatusBadge,
  pct,
  type Tone,
} from "@/components/admin/Stat";
import { DataTable } from "@/components/ui/DataTable";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type { ModuleLifecycle, ModuleStatusRow, ModuleStatusView } from "@/lib/admin-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminCenter.nav");
  return { title: t("moduleStatus") };
}

const lifecycleTone: Record<ModuleLifecycle, Tone> = {
  live: "ok",
  maintenance: "warn",
  off: "neutral",
  planned: "info",
};

const LIFECYCLES: readonly ModuleLifecycle[] = ["live", "maintenance", "off", "planned"];
const SCOPES = ["passive", "active", "repo", "feature"] as const;
const PLANS = ["free", "starter", "pro", "internal_full"] as const;

export default async function ModuleStatusPage() {
  const view = await loadProtected(() => serverApiFetch<ModuleStatusView>("/admin/modules/status"));
  const t = await getTranslations("adminCenter.moduleStatus");
  const tm = await getTranslations("adminCenter.modules");
  const tConsole = await getTranslations("adminCenter.console");
  const format = await getFormatter();
  const day = (v: string) => format.dateTime(new Date(v), { dateStyle: "medium", timeZone: "UTC" });
  const names = new Map(view.modules.map((m) => [m.key, m.name]));
  const planLabel = (k: string) =>
    (PLANS as readonly string[]).includes(k) ? tm(`plans.${k}`) : k;
  const kindLabel = (k: string) =>
    [
      "added",
      "plan",
      "changed",
      "module.toggle",
      "module.config",
      "module.active_enabled",
    ].includes(k)
      ? t(`kind.${k.replace(".", "_")}`)
      : k;

  const gateCell = (m: ModuleStatusRow) => {
    const g = m.gate;
    if (!g) return <span className="gh-muted">{t("noGate")}</span>;
    if (!g.measured)
      return <StatusBadge tone="crit">{tm("notMeasured", { gate: g.gate })}</StatusBadge>;
    return (
      <>
        <StatusBadge tone={g.meets_gate ? "ok" : "crit"}>
          {tm(g.meets_gate ? "gateMet" : "gateNotMet", { gate: g.gate })}
        </StatusBadge>
        <span className="mt-1 block text-xs tabular-nums">
          {t("gateNumbers", {
            precision: pct(g.precision),
            recall: pct(g.recall),
            fp: g.fp,
            tp: g.tp,
          })}
        </span>
        <span className="gh-muted block text-xs">
          {t("measuredAt")} <HashId value={g.source} chars={7} />
        </span>
      </>
    );
  };

  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={t("title")} intro={t("intro")} />

      <Section id="ms-summary-h" title={t("summaryHeading")} intro={t("summaryIntro")}>
        <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <Stat
            label={t("liveChecks")}
            value={view.summary.live_checks}
            tone="ok"
            hint={t("liveChecksHint")}
          />
          {view.summary.plans.map((p) => (
            <Stat
              key={p.key}
              label={planLabel(p.key)}
              value={p.modules}
              hint={t("planHint", { active: p.active_modules })}
            />
          ))}
        </dl>
      </Section>

      <Section id="ms-table-h" title={t("tableHeading")} intro={t("tableIntro")}>
        <DataTable
          caption={t("tableHeading")}
          tableClassName="min-w-[72rem]"
          search={{ label: t("search"), placeholder: t("searchPlaceholder") }}
          filters={[
            {
              key: "status",
              label: t("colStatus"),
              options: LIFECYCLES.map((s) => ({ value: s, label: t(`status.${s}`) })),
            },
            {
              key: "plan",
              label: t("colPlan"),
              options: PLANS.map((p) => ({ value: p, label: tm(`plans.${p}`) })),
            },
            {
              key: "scope",
              label: t("colScope"),
              options: SCOPES.map((s) => ({ value: s, label: t(`scope.${s}`) })),
            },
          ]}
          columns={[
            { key: "module", header: t("colModule"), rowHeader: true, sortable: true },
            { key: "status", header: t("colStatus"), sortable: true },
            { key: "plan", header: t("colPlan"), sortable: true },
            { key: "scope", header: t("colScope"), sortable: true },
            { key: "gate", header: t("colGate"), className: "text-sm" },
            { key: "owns", header: t("colOwns"), className: "text-xs" },
            { key: "updated", header: t("colUpdated"), sortable: true, className: "text-xs" },
          ]}
          defaultSort={{ key: "module", dir: "ascending" }}
          empty={{ title: t("emptyTitle"), body: t("emptyBody") }}
          rows={view.modules.map((m) => ({
            id: m.key,
            search: `${m.name} ${m.key} ${m.category} ${m.owns.join(" ")}`,
            filter: { status: m.status, plan: m.plan, scope: m.scope },
            sort: {
              module: m.name,
              status: LIFECYCLES.indexOf(m.status),
              plan: (PLANS as readonly string[]).indexOf(m.plan),
              scope: m.scope,
              updated: m.last_change ?? "",
            },
            cells: {
              module: (
                <span className="font-medium">
                  {m.name}
                  <span className="gh-muted block font-mono text-xs font-normal">{m.key}</span>
                </span>
              ),
              status: (
                <StatusBadge tone={lifecycleTone[m.status]}>{t(`status.${m.status}`)}</StatusBadge>
              ),
              plan: planLabel(m.plan),
              scope: t(`scope.${m.scope}`),
              gate: gateCell(m),
              owns: (
                <>
                  {m.owns.length ? (
                    <ul className="space-y-0.5 font-mono">
                      {m.owns.map((k) => (
                        <li key={k}>{k}</li>
                      ))}
                    </ul>
                  ) : (
                    <span className="gh-muted">{t("ownsNone")}</span>
                  )}
                  {m.takes_over.map((h) => (
                    <p key={`t-${h.key}`} className="gh-muted mt-1">
                      {t("takesOver", { key: h.key, from: names.get(h.check) ?? h.check })}
                    </p>
                  ))}
                  {m.hands_over.map((h) => (
                    <p key={`h-${h.key}`} className="gh-muted mt-1">
                      {t("handsOver", { key: h.key, to: names.get(h.check) ?? h.check })}
                    </p>
                  ))}
                </>
              ),
              updated: m.last_change ? day(m.last_change) : <span className="gh-muted">—</span>,
            },
          }))}
        />
      </Section>

      <Section id="ms-log-h" title={t("changelogHeading")} intro={t("changelogIntro")}>
        {view.changelog.length === 0 ? (
          <p className="gh-muted text-sm">{t("changelogEmpty")}</p>
        ) : (
          <ol className="space-y-3">
            {view.changelog.map((c) => (
              <li key={`${c.source}-${c.ref}`} className="gh-panel px-4 py-3 text-sm">
                <p className="flex flex-wrap items-center gap-2">
                  <time dateTime={c.at} className="tabular-nums">
                    {day(c.at)}
                  </time>
                  <StatusBadge tone={c.source === "migration" ? "info" : "neutral"}>
                    {kindLabel(c.kind)}
                  </StatusBadge>
                  <span className="gh-muted text-xs">
                    {c.source === "migration" ? t("fromMigration", { ref: c.ref }) : t("fromAdmin")}
                  </span>
                </p>
                <p className="mt-1 font-medium">
                  {c.modules.map((k) => names.get(k) ?? k).join(", ")}
                </p>
                {c.title ? (
                  <p className="gh-muted mt-0.5" lang="en">
                    {c.title}
                  </p>
                ) : null}
                {Object.keys(c.changes).length ? (
                  <p className="gh-muted mt-0.5 font-mono text-xs">
                    {Object.entries(c.changes)
                      .map(([k, v]) => `${k}: ${v}`)
                      .join(" · ")}
                  </p>
                ) : null}
              </li>
            ))}
          </ol>
        )}
      </Section>

      <Section id="ms-roadmap-h" title={t("roadmapHeading")}>
        <Panel>
          <p className="gh-measure text-sm">{t("roadmapBody")}</p>
          <p className="mt-2 text-sm">
            <Link href="/admin/modules" className="gh-link">
              {t("toModuleCenter")}
            </Link>
          </p>
        </Panel>
      </Section>
    </>
  );
}
