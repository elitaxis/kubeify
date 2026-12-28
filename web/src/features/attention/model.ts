import type { AttentionEntry } from "@/components/shell/attention"
import type { AttentionItem, AttentionKind } from "@/lib/api/types"
import { plural } from "@/lib/format"
import { linkTo, type AppLink, type StaticPath } from "@/lib/links"

export const attentionKey = (orgId: string) => `/orgs/${orgId}/attention`

const sections: Record<AttentionItem["section"], StaticPath> = {
  projects: "/projects",
  servers: "/servers",
  backups: "/backups",
  settings: "/settings",
}

// The pages about the thing an item names.
const resource = (item: AttentionItem) => ({ resourceId: item.subject?.id ?? "" })
const server = (item: AttentionItem) => ({ serverId: item.subject?.id ?? "" })

const subjectName = (item: AttentionItem) => item.subject?.name ?? ""
const where = (item: AttentionItem) => [item.project?.name, item.environment?.name].filter(Boolean).join(" · ")

// The page that shows each kind, and the sentence for it. Kinds a newer server adds (and this build doesn't
// know) are left out rather than shown without a place to go.
const views: Record<AttentionKind, (item: AttentionItem) => { link: AppLink; title: string; detail?: string }> = {
  resource_failed: (item) => ({ link: linkTo({ to: "/resources/$resourceId", params: resource(item) }), title: `${subjectName(item)} is failing`, detail: where(item) }),
  resource_degraded: (item) => ({ link: linkTo({ to: "/resources/$resourceId", params: resource(item) }), title: `${subjectName(item)} isn’t fully working`, detail: where(item) }),
  deploy_failed: (item) => ({
    link: linkTo({ to: "/resources/$resourceId/deployments", params: resource(item) }),
    title: `The latest deploy of ${subjectName(item)} failed`,
    detail: [where(item), "the previous version is still running"].filter(Boolean).join(", "),
  }),
  image_vulnerabilities: (item) => ({
    link: linkTo({ to: "/resources/$resourceId/security", params: resource(item) }),
    title: `${plural(item.count ?? 1, "fixable vulnerability", "fixable vulnerabilities")} in ${subjectName(item)}`,
    detail: [where(item), `the worst is ${item.detail === "critical" ? "critical" : "high"}`].filter(Boolean).join(", "),
  }),
  image_update_failed: (item) => ({
    link: linkTo({ to: "/resources/$resourceId/settings", params: resource(item) }),
    title: `Checking ${subjectName(item)} for a newer image failed`,
    detail: [where(item), "the last check couldn’t finish"].filter(Boolean).join(", "),
  }),
  approvals_waiting: (item) => ({ link: linkTo({ to: "/projects/approvals" }), title: `${plural(item.count ?? 1, "deploy")} waiting for your approval` }),
  server_offline: (item) => ({ link: linkTo({ to: "/servers/$serverId", params: server(item) }), title: `${subjectName(item)} is offline`, detail: "The server isn’t connected." }),
  cluster_unhealthy: (item) => ({ link: linkTo({ to: "/servers/clusters/$clusterId", params: { clusterId: item.subject?.id ?? "" } }), title: `Cluster ${subjectName(item)} is ${item.detail ?? "unhealthy"}` }),
  security_updates: (item) => ({
    link: linkTo({ to: "/servers/$serverId/updates", params: server(item) }),
    title: `${plural(item.count ?? 1, "security update")} on ${subjectName(item)}`,
    detail: item.total && item.total > (item.count ?? 0) ? `${item.total} updates in all` : undefined,
  }),
  reboot_required: (item) => ({ link: linkTo({ to: "/servers/$serverId/updates", params: server(item) }), title: `${subjectName(item)} needs a restart`, detail: "To finish installing updates." }),
  host_update_failed: (item) => ({ link: linkTo({ to: "/servers/$serverId/updates", params: server(item) }), title: `The last ${item.detail === "reboot" ? "restart" : "update"} of ${subjectName(item)} failed` }),
  auto_security_update_failed: (item) => ({
    link: linkTo({ to: "/servers/$serverId/updates", params: server(item) }),
    title: `The automatic security update of ${subjectName(item)} failed`,
    detail: "Those updates won’t be tried again automatically.",
  }),
  backup_failed: (item) => ({ link: linkTo({ to: "/backups/resources/$resourceId", params: resource(item) }), title: `The last backup of ${subjectName(item)} failed` }),
  backup_partial: (item) => ({ link: linkTo({ to: "/backups/resources/$resourceId", params: resource(item) }), title: `The last backup of ${subjectName(item)} is missing a copy`, detail: "Saved to some destinations only." }),
  self_backup_failed: () => ({ link: linkTo({ to: "/backups/kubeify" }), title: "Kubeify’s own backup failed", detail: "No newer backup succeeded." }),
  mail_not_configured: () => ({ link: linkTo({ to: "/settings/instance/mail" }), title: "Email isn’t set up", detail: "Invites, sign-up verification and password resets can’t be sent." }),
  certificate_expired: (item) => ({ link: certificateLink(item), title: `The HTTPS certificate for ${subjectName(item)} has expired` }),
  certificate_failed: (item) => ({ link: certificateLink(item), title: `The HTTPS certificate for ${subjectName(item)} couldn’t be issued` }),
  certificate_expiring: (item) => ({ link: certificateLink(item), title: `The HTTPS certificate for ${subjectName(item)} expires soon` }),
  certificate_renewal_failing: (item) => ({ link: certificateLink(item), title: `The HTTPS certificate for ${subjectName(item)} isn’t renewing`, detail: "The current one is still valid." }),
  kubeify_update: (item) => ({ link: linkTo({ to: "/settings/instance/updates" }), title: item.detail ? `Kubeify ${item.detail} is available` : "A Kubeify update is available" }),
}

function certificateLink(item: AttentionItem): AppLink {
  return item.instance ? { to: "/settings/instance/certificates" } : linkTo({ to: "/settings/certificates/$certificateId", params: { certificateId: item.subject?.id ?? "" } })
}

function entryId(item: AttentionItem): string {
  return [item.kind, item.subject?.id, item.instance ? "instance" : null].filter(Boolean).join(":")
}

export function toEntries(items: readonly AttentionItem[]): AttentionEntry[] {
  return items.flatMap((item) => {
    const view = views[item.kind] as (typeof views)[AttentionKind] | undefined
    const section = sections[item.section] as StaticPath | undefined
    if (!view || !section) return []
    const { link, title, detail } = view(item)
    return [{ id: entryId(item), kind: item.kind, section, link, tone: item.severity === "problem" ? "danger" : "warning", title, detail: detail || undefined, at: item.at ?? null }]
  })
}
