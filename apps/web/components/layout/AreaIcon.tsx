/**
 * The small icon of an app area (server- and client-safe). Decorative: the area is always named
 * in text next to it, so the icon is hidden from assistive technology. It takes the area accent
 * (gh-area-ink) from the nearest [data-area].
 */
import type { Area } from "@/lib/areas";

const PATHS: Record<Area, string> = {
  // magnifier
  scan: "M8.5 2a6.5 6.5 0 0 1 5.2 10.4l4 4-1.4 1.4-4-4A6.5 6.5 0 1 1 8.5 2Zm0 2a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9Z",
  // badge with a check mark
  verify:
    "M10 1.5 12.4 3l2.8-.1.9 2.7 2.2 1.7-.9 2.7.9 2.7-2.2 1.7-.9 2.7-2.8-.1L10 18.5 7.6 17l-2.8.1-.9-2.7-2.2-1.7.9-2.7-.9-2.7 2.2-1.7.9-2.7 2.8.1L10 1.5Zm3.3 5.8-4.2 4.2-2.1-2.1-1.3 1.3 3.4 3.4 5.5-5.5-1.3-1.3Z",
  // document
  reports: "M5 2h7l4 4v12H5V2Zm2 2v12h7V7h-3V4H7Zm1.5 5h4v1.5h-4V9Zm0 3h4v1.5h-4V12Z",
  // card
  billing:
    "M2 5a1.5 1.5 0 0 1 1.5-1.5h13A1.5 1.5 0 0 1 18 5v10a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 2 15V5Zm2 .5V7h12V5.5H4ZM4 9v5.5h12V9H4Zm1.5 3h4v1.5h-4V12Z",
  // shield
  security:
    "M10 1.5 17 4v5.2c0 4.1-2.9 7.7-7 9.3-4.1-1.6-7-5.2-7-9.3V4l7-2.5Zm0 2.1L5 5.4v3.8c0 3 2 5.8 5 7.2 3-1.4 5-4.2 5-7.2V5.4l-5-1.8Z",
  // person
  account:
    "M10 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8Zm0 2a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm0 7.5c3.9 0 7 2 7 4.5V18H3v-2c0-2.5 3.1-4.5 7-4.5Zm0 2c-2.7 0-4.6 1.2-5 2.5h10c-.4-1.3-2.3-2.5-5-2.5Z",
};

export function AreaIcon({ area, className = "h-4 w-4" }: { area: Area; className?: string }) {
  return (
    <svg
      viewBox="0 0 20 20"
      className={`gh-area-ink shrink-0 ${className}`}
      aria-hidden="true"
      focusable="false"
    >
      <path fill="currentColor" fillRule="evenodd" d={PATHS[area]} />
    </svg>
  );
}
