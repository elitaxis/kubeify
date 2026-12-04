import type { Route } from "next"
import type { Tone } from "@/components/ui/status"
import type { CatalogueView, ChannelKind, ChannelView, NotificationSeverity } from "@/lib/api/types"

export const CATALOG_KEY = "/notifications/catalog"

export const notificationsHref = "/settings/notifications" as Route
export const accountNotificationsHref = "/account/notifications" as Route

export function projectNotificationsHref(projectId: string): Route {
  return `/projects/${projectId}/notifications` as Route
}

export const kindLabels: Record<ChannelKind, string> = {
  email: "Email",
  slack: "Slack",
  discord: "Discord",
  telegram: "Telegram",
  webhook: "Webhook",
}

export const kindOptions = (Object.keys(kindLabels) as ChannelKind[]).map((kind) => ({ value: kind, label: kindLabels[kind] }))

export const severityOptions: { value: NotificationSeverity; label: string }[] = [
  { value: "info", label: "Everything" },
  { value: "warning", label: "Warnings and worse" },
  { value: "error", label: "Errors and worse" },
  { value: "critical", label: "Critical only" },
]

export function severityLabel(s: NotificationSeverity): string {
  return severityOptions.find((o) => o.value === s)?.label ?? s
}

// Where a channel sends, as far as the API shows it (URLs are credentials and never come back).
export function destination(c: ChannelView): string | null {
  return c.address ?? (c.chat_id ? `Chat ${c.chat_id}` : null) ?? c.host ?? null
}

export function channelStatus(c: ChannelView): { tone: Tone; label: string } {
  if (!c.enabled) return c.disabled_reason ? { tone: "danger", label: "Off after repeated failures" } : { tone: "idle", label: "Off" }
  // Failure details come back only for notification managers; others see a neutral state.
  const failures = c.consecutive_failures ?? 0
  if (failures > 0) return { tone: "warning", label: `Failing, ${failures} in a row` }
  return { tone: "success", label: "On" }
}

// Selections are stored as kinds (`deploy.failed`), groups (`deploy.*`) or `*`; screens work with a set of kinds.
export function expand(selectors: readonly string[], catalogue: CatalogueView): Set<string> {
  const kinds = new Set<string>()
  for (const s of selectors) {
    if (s === "*") catalogue.kinds.forEach((k) => kinds.add(k.kind))
    else if (s.endsWith(".*")) catalogue.kinds.filter((k) => `${k.group}.*` === s).forEach((k) => kinds.add(k.kind))
    else kinds.add(s)
  }
  return kinds
}

export function compress(kinds: ReadonlySet<string>, catalogue: CatalogueView, available = catalogue.kinds): string[] {
  if (available.length > 0 && available.length === catalogue.kinds.length && available.every((k) => kinds.has(k.kind))) return ["*"]
  const out: string[] = []
  for (const g of catalogue.groups) {
    const inGroup = available.filter((k) => k.group === g.group)
    if (inGroup.length === 0) continue
    const chosen = inGroup.filter((k) => kinds.has(k.kind))
    const whole = catalogue.kinds.filter((k) => k.group === g.group)
    if (chosen.length === whole.length) out.push(`${g.group}.*`)
    else out.push(...chosen.map((k) => k.kind))
  }
  return out
}

// "Deploys, backup failed" — groups by name when whole, kinds by label otherwise.
export function summarize(selectors: readonly string[], catalogue: CatalogueView | undefined): string {
  if (selectors.length === 0) return "Nothing"
  if (selectors.includes("*")) return "All events"
  if (!catalogue) return selectors.join(", ")
  // Catalogue order (deploys before backups), whatever order they were stored in.
  const position = (s: string) => {
    const i = catalogue.kinds.findIndex((k) => (s.endsWith(".*") ? `${k.group}.*` === s : k.kind === s))
    return i === -1 ? Number.MAX_SAFE_INTEGER : i
  }
  return [...selectors]
    .sort((a, b) => position(a) - position(b))
    .map((s) => {
      if (s.endsWith(".*")) return catalogue.groups.find((g) => `${g.group}.*` === s)?.label ?? s
      return catalogue.kinds.find((k) => k.kind === s)?.label ?? s
    })
    .map((label, i) => (i === 0 ? label : label.charAt(0).toLowerCase() + label.slice(1)))
    .join(", ")
}
