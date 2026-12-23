import type { Route } from "next"
import type { AttentionEntry } from "@/components/shell/attention"
import type { AttentionItem, AttentionKind } from "@/lib/api/types"
import { plural } from "@/lib/format"

export const attentionKey = (orgId: string) => `/orgs/${orgId}/attention`

const r = (path: string) => path as Route

const sections: Record<AttentionItem["section"], Route> = {
  projects: r("/projects"),
  servers: r("/servers"),
  backups: r("/backups"),
  settings: r("/settings"),
}

const subjectName = (item: AttentionItem) => item.subject?.name ?? ""
const where = (item: AttentionItem) => [item.project?.name, item.environment?.name].filter(Boolean).join(" · ")

// The page that shows each kind, and the sentence for it. Kinds a newer server adds (and this build doesn't
// know) are left out rather than shown without a place to go.
const views: Record<AttentionKind, (item: AttentionItem) => { href: Route; title: string; detail?: string }> = {
  resource_failed: (item) => ({ href: r(`/resources/${item.subject?.id}`), title: `${subjectName(item)} is failing`, detail: where(item) }),
  resource_degraded: (item) => ({ href: r(`/resources/${item.subject?.id}`), title: `${subjectName(item)} isn’t fully working`, detail: where(item) }),
  deploy_failed: (item) => ({
    href: r(`/resources/${item.subject?.id}/deployments`),
    title: `The latest deploy of ${subjectName(item)} failed`,
    detail: [where(item), "the previous version is still running"].filter(Boolean).join(", "),
  }),
  image_vulnerabilities: (item) => ({
    href: r(`/resources/${item.subject?.id}/security`),
    title: `${plural(item.count ?? 1, "fixable vulnerability", "fixable vulnerabilities")} in ${subjectName(item)}`,
    detail: [where(item), `the worst is ${item.detail === "critical" ? "critical" : "high"}`].filter(Boolean).join(", "),
  }),
  image_update_failed: (item) => ({
    href: r(`/resources/${item.subject?.id}/settings`),
    title: `Checking ${subjectName(item)} for a newer image failed`,
    detail: [where(item), "the last check couldn’t finish"].filter(Boolean).join(", "),
  }),
  approvals_waiting: (item) => ({ href: r("/projects/approvals"), title: `${plural(item.count ?? 1, "deploy")} waiting for your approval` }),
  server_offline: (item) => ({ href: r(`/servers/${item.subject?.id}`), title: `${subjectName(item)} is offline`, detail: "The server isn’t connected." }),
  cluster_unhealthy: (item) => ({ href: r(`/servers/clusters/${item.subject?.id}`), title: `Cluster ${subjectName(item)} is ${item.detail ?? "unhealthy"}` }),
  security_updates: (item) => ({
    href: r(`/servers/${item.subject?.id}/updates`),
    title: `${plural(item.count ?? 1, "security update")} on ${subjectName(item)}`,
    detail: item.total && item.total > (item.count ?? 0) ? `${item.total} updates in all` : undefined,
  }),
  reboot_required: (item) => ({ href: r(`/servers/${item.subject?.id}/updates`), title: `${subjectName(item)} needs a restart`, detail: "To finish installing updates." }),
  host_update_failed: (item) => ({ href: r(`/servers/${item.subject?.id}/updates`), title: `The last ${item.detail === "reboot" ? "restart" : "update"} of ${subjectName(item)} failed` }),
  auto_security_update_failed: (item) => ({
    href: r(`/servers/${item.subject?.id}/updates`),
    title: `The automatic security update of ${subjectName(item)} failed`,
    detail: "Those updates won’t be tried again automatically.",
  }),
  backup_failed: (item) => ({ href: r(`/backups/resources/${item.subject?.id}`), title: `The last backup of ${subjectName(item)} failed` }),
  backup_partial: (item) => ({ href: r(`/backups/resources/${item.subject?.id}`), title: `The last backup of ${subjectName(item)} is missing a copy`, detail: "Saved to some destinations only." }),
  self_backup_failed: () => ({ href: r("/backups/kubeify"), title: "Kubeify’s own backup failed", detail: "No newer backup succeeded." }),
  mail_not_configured: () => ({ href: r("/settings/instance/mail"), title: "Email isn’t set up", detail: "Invites, sign-up verification and password resets can’t be sent." }),
  certificate_expired: (item) => ({ href: certificateHref(item), title: `The HTTPS certificate for ${subjectName(item)} has expired` }),
  certificate_failed: (item) => ({ href: certificateHref(item), title: `The HTTPS certificate for ${subjectName(item)} couldn’t be issued` }),
  certificate_expiring: (item) => ({ href: certificateHref(item), title: `The HTTPS certificate for ${subjectName(item)} expires soon` }),
  certificate_renewal_failing: (item) => ({ href: certificateHref(item), title: `The HTTPS certificate for ${subjectName(item)} isn’t renewing`, detail: "The current one is still valid." }),
  kubeify_update: (item) => ({ href: r("/settings/instance/updates"), title: item.detail ? `Kubeify ${item.detail} is available` : "A Kubeify update is available" }),
}

function certificateHref(item: AttentionItem): Route {
  return item.instance ? r("/settings/instance/certificates") : r(`/settings/certificates/${item.subject?.id}`)
}

function entryId(item: AttentionItem): string {
  return [item.kind, item.subject?.id, item.instance ? "instance" : null].filter(Boolean).join(":")
}

export function toEntries(items: readonly AttentionItem[]): AttentionEntry[] {
  return items.flatMap((item) => {
    const view = views[item.kind] as (typeof views)[AttentionKind] | undefined
    const section = sections[item.section] as Route | undefined
    if (!view || !section) return []
    const { href, title, detail } = view(item)
    return [{ id: entryId(item), kind: item.kind, section, href, tone: item.severity === "problem" ? "danger" : "warning", title, detail: detail || undefined, at: item.at ?? null }]
  })
}
