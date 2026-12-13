/**
 * Line icons for the landing page (24 px grid, 1.75 px stroke, currentColor). Decorative: the
 * text next to each icon carries the meaning, so every icon is aria-hidden.
 */
import type { Category } from "@/lib/public-plans";

export type LandingIconName = Category | "verify" | "scan" | "report" | "fix" | "check" | "lock";

const PATHS: Record<LandingIconName, string[]> = {
  tls: ["M7 11V8a5 5 0 0 1 10 0v3", "M5 11h14v10H5z", "M12 15v2"],
  headers: ["M4 5h16", "M4 10h10", "M4 15h16", "M4 20h7"],
  secrets: ["M14 4a5 5 0 1 1-4.6 7H4v4h3v3h3v-3.4", "M16 9h.01"],
  panels: ["M3 5h18v12H3z", "M8 21h8", "M12 17v4", "M7 9h4", "M7 12h7"],
  email: ["M3 6h18v12H3z", "m3 7 9 6 9-6"],
  files: ["M6 3h8l4 4v14H6z", "M14 3v4h4", "M9 13h6", "M9 17h6"],
  leaks: ["M12 3s6 6.5 6 11a6 6 0 0 1-12 0c0-4.5 6-11 6-11z", "M10 15a2 2 0 0 0 2 2"],
  xss: ["m8 8-4 4 4 4", "m16 8 4 4-4 4", "m14 5-4 14"],
  sqli: [
    "M5 6c0-1.7 3.1-3 7-3s7 1.3 7 3-3.1 3-7 3-7-1.3-7-3z",
    "M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6",
    "M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3",
  ],
  redirect: ["M4 12h12", "m12 6 6 6-6 6", "M20 5v14"],
  traversal: ["M3 7h6l2 2h10v10H3z", "M9 14h6", "m13 12 2 2-2 2"],
  ssrf: ["M5 5h6v6H5z", "M13 13h6v6h-6z", "M11 8h4a2 2 0 0 1 2 2v3", "m15 11 2 2 2-2"],
  graphql: ["M12 3 20 7.5v9L12 21l-8-4.5v-9z", "M12 3v18", "M4 7.5l16 9", "M20 7.5l-16 9"],
  verify: ["M12 3 19 6v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z", "m9 12 2 2 4-4"],
  scan: ["M11 4a7 7 0 1 1 0 14 7 7 0 0 1 0-14z", "m20 20-4-4"],
  report: ["M6 3h12v18H6z", "M9 8h6", "M9 12h6", "M9 16h3"],
  fix: [
    "M14.7 6.3a4 4 0 0 0-5.4 5.2L4 16.8V20h3.2l5.3-5.3a4 4 0 0 0 5.2-5.4l-2.4 2.4-2.6-.5-.5-2.6z",
  ],
  check: ["m5 12 5 5 9-10"],
  lock: ["M7 11V8a5 5 0 0 1 10 0v3", "M5 11h14v10H5z"],
};

export function LandingIcon({
  name,
  className = "h-6 w-6",
}: {
  name: LandingIconName;
  className?: string;
}) {
  return (
    <svg
      viewBox="0 0 24 24"
      className={className}
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {PATHS[name].map((d) => (
        <path key={d} d={d} />
      ))}
    </svg>
  );
}
