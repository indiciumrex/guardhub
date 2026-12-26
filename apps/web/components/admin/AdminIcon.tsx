/** Line icons of the admin console (24 px grid, 2 px stroke). Decorative: always next to text. */
import type { AdminNavIcon } from "@/lib/admin-nav";

const PATHS: Record<AdminNavIcon, string> = {
  home: "M4 11 12 4l8 7v9h-5v-6H9v6H4z",
  users:
    "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 6.5M18 14a6.5 6.5 0 0 1 3.5 6",
  tag: "M3 12V4h8l10 10-8 7zM7.5 8h.01",
  verified: "M12 3l7 3v5c0 4.3-2.9 7.3-7 9-4.1-1.7-7-4.7-7-9V6zM9.3 12l1.9 1.9 3.6-3.8",
  globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18",
  help: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.7M12 17h.01",
  grid: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
  sliders: "M4 7h10M18 7h2M4 17h2M10 17h10M16 5v4M8 15v4",
  queue: "M4 6h16M4 12h16M4 18h9",
  history: "M4 12a8 8 0 1 0 2.5-5.8L4 8M4 4v4h4M12 8v4l3 2",
  eye: "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
  alert: "M12 4 2.5 20h19zM12 10v4M12 17h.01",
  bars: "M5 20v-6M12 20V4M19 20v-9",
  shield: "M12 3l7 3v5c0 4.3-2.9 7.3-7 9-4.1-1.7-7-4.7-7-9V6zM12 8v4M12 15h.01",
  file: "M5 3h10l4 4v14H5zM9 11h6M9 15h6",
  layers: "m12 3 9 5-9 5-9-5zM3 13l9 5 9-5",
  repeat: "M4 11V9a3 3 0 0 1 3-3h13M17 3l3 3-3 3M20 13v2a3 3 0 0 1-3 3H4M7 21l-3-3 3-3",
  card: "M3 5h18v14H3zM3 10h18M7 15h3",
  coins:
    "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM15 9c-.6-1-1.6-1.5-3-1.5-1.800 0-3 .8-3 2.200 0 3.200 6 1.400 6 4.600 0 1.400-1.200 2.200-3 2.200-1.400 0-2.400-.5-3-1.500M12 6v12",
  rocket: "M12 3v12M7 8l5-5 5 5M4 15v5h16v-5",
  log: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  bell: "M6 16V11a6 6 0 0 1 12 0v5l2 2H4zM10 21h4",
  scale: "M12 4v16M7 20h10M5 7h14M5 7l-3 7h6zM19 7l-3 7h6z",
  plug: "M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4",
  lock: "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4",
  gear: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 2v4M12 18v4M2 12h4M18 12h4M5 5l2.800 2.800M16.200 16.200 19 19M19 5l-2.800 2.800M7.800 16.200 5 19",
};

export function AdminIcon({
  name,
  className = "h-[18px] w-[18px]",
}: {
  name: AdminNavIcon;
  className?: string;
}) {
  return (
    <svg
      viewBox="0 0 24 24"
      className={`shrink-0 ${className}`}
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
