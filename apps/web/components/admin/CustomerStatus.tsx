/**
 * A customer's account status as a badge (server- and client-safe): icon + words, never colour
 * alone. Suspended is the warning state; archived is quiet; a plain disable is "locked".
 */
import { useTranslations } from "next-intl";
import { StatusBadge, type Tone } from "@/components/ui/Badge";
import type { CustomerStatus } from "@/lib/admin-types";

const TONE: Record<CustomerStatus, Tone> = {
  active: "ok",
  suspended: "crit",
  archived: "neutral",
  disabled: "locked",
};

export function CustomerStatusBadge({ status }: { status: CustomerStatus }) {
  const t = useTranslations("adminCenter.customers.status");
  return <StatusBadge tone={TONE[status]}>{t(status)}</StatusBadge>;
}
