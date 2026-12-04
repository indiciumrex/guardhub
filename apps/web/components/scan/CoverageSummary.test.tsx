import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import type { ActiveCoverage, ProgressItem } from "@/lib/types";
import { CoverageSummary } from "./CoverageSummary";

const coverage: ActiveCoverage = {
  pages_crawled: 12,
  points_tested: 8,
  requests: 40,
  active_checks: ["active_xss", "active_sqli"],
};

const progress: ProgressItem[] = [
  { check_id: "active_xss", name: "Reflected XSS", status: "done" },
  { check_id: "active_sqli", name: "SQL injection", status: "done" },
];

describe("CoverageSummary", () => {
  it("shows the crawl reach and which active tests ran", () => {
    renderWithIntl(<CoverageSummary coverage={coverage} progress={progress} />);
    expect(screen.getByText("12")).toBeInTheDocument();
    expect(screen.getByText("8")).toBeInTheDocument();
    expect(screen.getByText("40")).toBeInTheDocument();
    // active checks are shown by their human names, resolved from progress
    expect(screen.getByText("Reflected XSS, SQL injection")).toBeInTheDocument();
  });

  it("falls back to the check id when a name is not in progress", () => {
    renderWithIntl(<CoverageSummary coverage={coverage} progress={[]} />);
    expect(screen.getByText("active_xss, active_sqli")).toBeInTheDocument();
  });
});
