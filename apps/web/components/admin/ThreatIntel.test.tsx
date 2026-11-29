import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import type { ThreatView } from "@/lib/admin-types";
import { ThreatBadges, percentileRank } from "./ThreatIntel";

const log4j: ThreatView = {
  kev: true,
  kev_cves: ["CVE-2021-44228"],
  kev_date_added: "2021-12-10",
  ransomware: true,
  epss: 0.97,
  epss_percentile: 0.999,
  epss_cve: "CVE-2021-44228",
  intel_fetched_at: "2026-11-29T10:00:00Z",
};

describe("ThreatBadges", () => {
  it("shows the KEV badge in words, the ransomware note and the EPSS score", () => {
    renderWithIntl(<ThreatBadges threat={log4j} />);
    expect(screen.getByText("Known exploited (KEV)")).toBeInTheDocument();
    expect(screen.getByText("Used in ransomware campaigns")).toBeInTheDocument();
    expect(screen.getByText("EPSS 0.97 (99th pct)")).toBeInTheDocument();
    expect(screen.getByText(/In CISA KEV since/)).toBeInTheDocument();
  });

  it("is localised (Turkish)", () => {
    renderWithIntl(<ThreatBadges threat={log4j} />, "tr");
    expect(screen.getByText("Aktif olarak istismar ediliyor (KEV)")).toBeInTheDocument();
    expect(screen.getByText("EPSS 0,97 (99. yüzdelik dilim)")).toBeInTheDocument();
  });

  it("shows only EPSS when the CVE is not in KEV, and nothing without data", () => {
    renderWithIntl(
      <ThreatBadges
        threat={{
          ...log4j,
          kev: false,
          kev_cves: [],
          kev_date_added: null,
          ransomware: false,
          epss: 0.02,
          epss_percentile: 0.42,
        }}
      />,
    );
    expect(screen.queryByText("Known exploited (KEV)")).toBeNull();
    expect(screen.getByText("EPSS 0.02 (42nd pct)")).toBeInTheDocument();
    const { container } = renderWithIntl(<ThreatBadges threat={null} />);
    expect(container.textContent).toBe("");
  });

  it("ranks percentiles without rounding up", () => {
    expect(percentileRank(0.999)).toBe(99);
    expect(percentileRank(1)).toBe(100);
    expect(percentileRank(0.4299)).toBe(42);
    expect(percentileRank(-1)).toBe(0);
  });
});
