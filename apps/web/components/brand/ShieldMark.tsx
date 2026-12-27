/**
 * The GuardHub shield mark in the interface: a blue shield with a white check, readable on light
 * and dark surfaces. Decorative by default; pass `title` to expose it to assistive tech.
 */
interface ShieldMarkProps {
  className?: string;
  title?: string;
}

export function ShieldMark({ className = "h-8 w-8", title }: ShieldMarkProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      className={className}
      role={title ? "img" : undefined}
      aria-hidden={title ? undefined : true}
      focusable="false"
    >
      {title ? <title>{title}</title> : null}
      <path d="M12 2l8 3v6c0 5-3.4 8.5-8 11-4.6-2.5-8-6-8-11V5z" className="fill-brand" />
      <path
        d="m8.3 12 2.4 2.4 4.9-4.9"
        fill="none"
        stroke="#fff"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
