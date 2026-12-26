/**
 * Deploys & gates (read-only): the running version, component health, the lab gates per check and
 * what each deploy gate proves. The deploy agent on the server runs the gates and does not report
 * their results to the API, so this page explains them and never shows a made-up pass.
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import { gateSummary } from "@/components/admin/SafetyStatus";
import { HashId, KV, PageHeader, Panel, StatusBadge } from "@/components/admin/Stat";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type { CenterModule, ModuleStatusView, Overview } from "@/lib/admin-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminShell.items");
  return { title: t("deploys") };
}

/** ops/deploy/cd.sh, run_gates, in the order they run; K covers the whole window. */
const DEPLOY_GATES = ["E", "C", "F", "H", "J", "G", "K"] as const;

export default async function AdminSystemPage() {
  const [overviewR, modulesR, statusR] = await loadProtected(() =>
    Promise.allSettled([
      serverApiFetch<Overview>("/admin/overview"),
      serverApiFetch<CenterModule[]>("/admin/modules"),
      serverApiFetch<ModuleStatusView>("/admin/modules/status"),
    ]),
  );
  const health = overviewR.status === "fulfilled" ? overviewR.value.health : null;
  const modules = modulesR.status === "fulfilled" ? modulesR.value : null;
  const migrations =
    statusR.status === "fulfilled"
      ? statusR.value.changelog.filter((c) => c.source === "migration").slice(0, 5)
      : null;
  const t = await getTranslations("adminShell.system");
  const ts = await getTranslations("adminShell");
  const tc = await getTranslations("adminCenter.common");
  const tHealth = await getTranslations("health");
  const tConsole = await getTranslations("adminCenter.console");
  const format = await getFormatter();
  const version = process.env.GUARDHUB_VERSION?.trim();
  const status = (s: string) => (
    <StatusBadge tone={s === "ok" ? "ok" : s === "degraded" ? "warn" : "crit"}>
      {tHealth.has(s) ? tHealth(s) : s}
    </StatusBadge>
  );
  const unavailable = <p className="gh-muted text-sm">{tc("unavailable")}</p>;

  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={ts("items.deploys")} intro={t("intro")} />
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel id="sys-running-h" title={t("running")}>
          <KV
            rows={[
              {
                key: "version",
                label: t("version"),
                value: version ? <HashId value={version} chars={12} /> : tc("unknown"),
              },
              ...(health
                ? [
                    { key: "overall", label: t("overall"), value: status(health.status) },
                    ...Object.entries(health.components).map(([name, s]) => ({
                      key: name,
                      label: tc.has(`component.${name}`) ? tc(`component.${name}`) : name,
                      value: status(s),
                    })),
                  ]
                : [{ key: "overall", label: t("overall"), value: tc("unknown") }]),
            ]}
          />
        </Panel>
        <Panel id="sys-lab-h" title={t("lab")} intro={t("labIntro")}>
          {modules ? (
            <KV
              rows={(["L", "M"] as const).map((gate) => {
                const g = gateSummary(modules, gate);
                return {
                  key: gate,
                  label: ts(`dashboard.lab${gate}`),
                  value: (
                    <StatusBadge tone={g.failed ? "crit" : g.unmeasured ? "warn" : "ok"}>
                      {ts("dashboard.ofTotal", { count: g.met, total: g.total })}
                    </StatusBadge>
                  ),
                };
              })}
            />
          ) : (
            unavailable
          )}
          <Link href="/admin/modules/status" className="gh-link mt-3 inline-block text-sm">
            {t("toModules")}
          </Link>
        </Panel>
      </div>
      <Panel id="sys-gates-h" title={t("gates")} intro={t("gatesIntro")}>
        <dl className="grid gap-x-8 gap-y-3 text-sm md:grid-cols-2">
          {DEPLOY_GATES.map((g) => (
            <div key={g} className="flex gap-3">
              <dt className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-slate-300 font-mono text-xs font-bold dark:border-navy-600">
                {g}
              </dt>
              <dd className="pt-1">{t(`gate.${g}`)}</dd>
            </div>
          ))}
        </dl>
        <p className="gh-muted mt-4 text-xs">{t("gatesSource")}</p>
      </Panel>
      <Panel id="sys-migrations-h" title={t("migrations")} intro={t("migrationsIntro")}>
        {!migrations ? (
          unavailable
        ) : migrations.length === 0 ? (
          <p className="gh-muted text-sm">{tc("none")}</p>
        ) : (
          <KV
            rows={migrations.map((m) => ({
              key: m.ref,
              label: (
                <>
                  <span className="font-mono text-xs">{m.ref}</span> {m.title}
                </>
              ),
              value: format.dateTime(new Date(m.at), { dateStyle: "medium", timeZone: "UTC" }),
            }))}
          />
        )}
      </Panel>
    </>
  );
}
