/**
 * Buttons and button-styled links (server- and client-safe). Four variants: primary (the one main
 * action of a view), secondary, danger (destructive or safety stops) and ghost (quiet toolbar
 * actions); three sizes. Icon-only buttons must pass an aria-label (enforced by the types).
 */
import type { AnchorHTMLAttributes, ButtonHTMLAttributes, ReactNode } from "react";
import Link from "next/link";

export type ButtonVariant = "primary" | "secondary" | "danger" | "ghost";
export type ButtonSize = "sm" | "md" | "lg";

const base =
  "inline-flex items-center justify-center gap-2 rounded-lg font-semibold whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-60 aria-disabled:pointer-events-none aria-disabled:opacity-60";

const variants: Record<ButtonVariant, string> = {
  primary:
    "bg-teal-700 text-white shadow-sm hover:bg-teal-800 dark:bg-teal-300 dark:text-navy-950 dark:hover:bg-teal-200",
  secondary:
    "border border-slate-300 bg-white text-navy-900 hover:bg-slate-100 dark:border-navy-700 dark:bg-navy-900 dark:text-slate-100 dark:hover:bg-navy-800",
  danger:
    "bg-red-700 text-white shadow-sm hover:bg-red-800 dark:bg-red-300 dark:text-navy-950 dark:hover:bg-red-200",
  ghost: "text-navy-900 hover:bg-slate-100 dark:text-slate-100 dark:hover:bg-navy-800",
};

const sizes: Record<ButtonSize, string> = {
  sm: "min-h-9 px-3 py-1.5 text-sm",
  md: "min-h-11 px-4 py-2 text-sm",
  lg: "min-h-12 px-5 py-2.5 text-base",
};

const iconSizes: Record<ButtonSize, string> = {
  sm: "min-h-9 min-w-9 p-1.5",
  md: "min-h-11 min-w-11 p-2",
  lg: "min-h-12 min-w-12 p-2.5",
};

export function buttonClass({
  variant = "secondary",
  size = "md",
  iconOnly = false,
  className = "",
}: {
  variant?: ButtonVariant;
  size?: ButtonSize;
  iconOnly?: boolean;
  className?: string;
} = {}): string {
  return `${base} ${variants[variant]} ${iconOnly ? iconSizes[size] : sizes[size]} ${className}`.trim();
}

type Common = { variant?: ButtonVariant; size?: ButtonSize; icon?: ReactNode };
type Labelled =
  | { iconOnly?: false; children: ReactNode }
  | { iconOnly: true; "aria-label": string; children?: never };

export type ButtonProps = Common &
  Labelled &
  Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children" | "aria-label">;

export function Button({
  variant,
  size,
  icon,
  iconOnly,
  className,
  type = "button",
  children,
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      className={buttonClass({ variant, size, iconOnly, className })}
      {...(rest as ButtonHTMLAttributes<HTMLButtonElement>)}
    >
      {icon}
      {children}
    </button>
  );
}

export type ButtonLinkProps = Common &
  Labelled & { href: string } & Omit<
    AnchorHTMLAttributes<HTMLAnchorElement>,
    "href" | "children" | "aria-label"
  >;

/** A link that looks like a button (navigation, not an action). */
export function ButtonLink({
  variant,
  size,
  icon,
  iconOnly,
  className,
  href,
  children,
  ...rest
}: ButtonLinkProps) {
  return (
    <Link
      href={href}
      className={buttonClass({ variant, size, iconOnly, className })}
      {...(rest as AnchorHTMLAttributes<HTMLAnchorElement>)}
    >
      {icon}
      {children}
    </Link>
  );
}
