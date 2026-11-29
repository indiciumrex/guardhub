/**
 * Severity badge: a distinct icon shape + a text label, so severity is never conveyed by
 * colour alone (WCAG 1.4.1). The shapes and colours live in the shared Badge primitive.
 */
import type { Severity } from "@/lib/types";
import { Badge } from "@/components/ui/Badge";

export { SEVERITY_ORDER, SeverityIcon, severityClasses } from "@/components/ui/Badge";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge severity={severity} />;
}
