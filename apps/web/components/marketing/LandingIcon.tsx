/**
 * Line icons for the marketing pages (24 px grid, 2 px stroke, currentColor). Decorative: the
 * text next to each icon carries the meaning, so every icon is aria-hidden.
 */
const PATHS = {
  search: ["M11 4a7 7 0 1 1 0 14 7 7 0 0 1 0-14z", "m20 20-3.2-3.2"],
  bolt: ["M13 2 4 13h7l-1 9 9-11h-7z"],
  shield: ["M12 3l7 3v5c0 4.3-2.9 7.3-7 9-4.1-1.7-7-4.7-7-9V6z", "m9.3 12 1.9 1.9 3.6-3.8"],
  refresh: [
    "M4 12a8 8 0 0 1 13.7-5.6L20 8",
    "M20 4v4h-4",
    "M20 12a8 8 0 0 1-13.7 5.6L4 16",
    "M4 20v-4h4",
  ],
  guide: ["M5 4h11l3 3v13H5z", "M9 10h6", "M9 14h6"],
  target: ["M12 3a9 9 0 1 0 9 9", "m8.5 12 2.4 2.4 5-5.2"],
  check: ["M20 6 9 17l-5-5"],
  menu: ["M4 7h16", "M4 12h16", "M4 17h16"],
  close: ["m6 6 12 12", "m18 6-12 12"],
} as const;

export type LandingIconName = keyof typeof PATHS;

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
      strokeWidth={2}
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
