import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import { ScanPdfButton, scanPdfHref } from "./ScanPdfButton";

describe("ScanPdfButton", () => {
  it("is a one-click download of the scan's PDF in the viewer's language", () => {
    renderWithIntl(<ScanPdfButton scanId="scan-42" />);
    const link = screen.getByRole("link", { name: "Download PDF report" });
    expect(link).toHaveAttribute("href", "/api/v1/scans/scan-42/report.pdf?locale=en");
    expect(link).toHaveAttribute("download");
    expect(link).toHaveAccessibleDescription(
      "A presentation-ready report of this scan, to send to your client.",
    );
  });

  it("asks for Turkish in Turkish and for English in every other language", () => {
    renderWithIntl(<ScanPdfButton scanId="scan-7" />, "tr");
    const link = screen.getByRole("link", { name: "PDF raporunu indir" });
    expect(link).toHaveAttribute("href", "/api/v1/scans/scan-7/report.pdf?locale=tr");
    expect(scanPdfHref("a/b", "de")).toBe("/api/v1/scans/a%2Fb/report.pdf?locale=en");
  });
});
