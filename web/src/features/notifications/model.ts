import type { Tone } from "@/components/ui/status"
import type { CatalogueView, ChannelKind, ChannelView, NotificationSeverity } from "@/lib/api/types"
import { linkTo, type AppLink } from "@/lib/links"

export const CATALOG_KEY = "/notifications/catalog"

export const notificationsLink = linkTo({ to: "/settings/notifications" })
export const accountNotificationsLink = linkTo({ to: "/account/notifications" })

export function projectNotificationsLink(projectId: string): AppLink {
  return linkTo({ to: "/projects/$projectId/notifications", params: { projectId } })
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
  { value: "warning", label: "Warnings and above" },
  { value: "error", label: "Errors and above" },
  { value: "critical", label: "Critical only" },
]

// The catalogue's labels come from the API; these few read better in plain words.
const kindWords: Record<string, string> = {
  "backup.partial": "Backup missing a copy",
  "certificate.expiring": "HTTPS certificate expiring",
  "certificate.issue_failed": "HTTPS certificate not issued",
  "update.available": "Server updates available",
  "update.succeeded": "Server update succeeded",
  "update.failed": "Server update failed",
  "cloudflare.policy_conflict": "Cloudflare name has a conflict",
  "cloudflare.custom_hostnames_ssl_full": "Customer domains use looser HTTPS checks",
}
const groupWords: Record<string, string> = { certificate: "HTTPS certificates" }

export function kindName(kind: { kind: string; label: string }): string {
  return kindWords[kind.kind] ?? kind.label
}

export function groupName(group: { group: string; label: string }): string {
  return groupWords[group.group] ?? group.label
}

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

// "Deploys, backup failed": groups by name when whole, kinds by label otherwise.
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
      if (s.endsWith(".*")) {
        const group = catalogue.groups.find((g) => `${g.group}.*` === s)
        return group ? groupName(group) : s
      }
      const kind = catalogue.kinds.find((k) => k.kind === s)
      return kind ? kindName(kind) : s
    })
    .map((label, i) => (i === 0 ? label : label.charAt(0).toLowerCase() + label.slice(1)))
    .join(", ")
}

// A delivery's error as the API words it ("the receiver answered 404: no such hook"), in plain words.
export function deliveryError(text: string): string {
  const answered = /^the receiver answered (\d{3})(?:: (.*))?$/i.exec(text.trim())
  if (!answered) return text
  const code = Number(answered[1])
  const detail = answered[2]
  const what =
    code === 404 || code === 410
      ? "couldn’t find that address"
      : code === 401 || code === 403
        ? "refused the message"
        : code === 429
          ? "is blocking messages for now"
          : code >= 500
            ? "had a server error"
            : `answered with code ${code}`
  return `The receiver ${what}${detail ? `: ${detail}` : ""}`.replace(/([^.!?…])\.*$/, "$1.")
}
