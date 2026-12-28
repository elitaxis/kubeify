import type { ReactNode } from "react"
import { pathMark } from "@/components/shell/attention"
import { useAttentionEntries } from "@/components/shell/attention-context"
import { PageHeader } from "@/components/ui/page-header"
import { Status } from "@/components/ui/status"
import type { Certificate } from "@/features/certs/types"
import type { CloudflareConnectionList } from "@/features/cloudflare/types"
import type { ChannelList, GithubApp, Invite, ItemList, Membership, OrgRegistry, UpdatesOverview, VersionResponse } from "@/lib/api/types"
import { useApi, type Snapshot } from "@/lib/data"
import { plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import { linkTo } from "@/lib/links"
import { instanceHome, orgSettings, visibleItems } from "./nav"
import { joined, OverviewRows, type OverviewRow } from "./overview"
import { SettingsBody } from "./settings-body"
import styles from "./settings.module.css"

// A loaded value as a summary: `undefined` while loading, a quiet "Couldn’t load" on an error.
function summarize<T>(snapshot: Snapshot<T>, render: (data: T) => ReactNode): ReactNode | undefined {
  if (snapshot.data !== undefined) return render(snapshot.data)
  if (snapshot.error) return <span className={styles.quiet}>Couldn’t load</span>
  return undefined
}

function githubSummary(apps: GithubApp[]): ReactNode {
  if (apps.length === 0) return "Not connected"
  const active = apps.filter((app) => app.state === "active")
  if (active.length === 0) return <Status tone="pending" label="Waiting for GitHub" />
  if (active.length === 1) {
    const app = active[0]!
    return joined(<span translate="no">{app.name}</span>, app.owner_login ? <span translate="no">{app.owner_login}</span> : null)
  }
  return plural(active.length, "app")
}

function certificatesSummary(certs: Certificate[]): ReactNode {
  if (certs.length === 0) return "No certificates"
  const failing = certs.filter((cert) => cert.state === "failed" || cert.state === "expired").length
  const expiring = certs.filter((cert) => cert.state === "expiring").length
  return joined(
    plural(certs.length, "certificate"),
    failing > 0 ? <Status tone="danger" label={`${failing} failing`} /> : null,
    expiring > 0 ? <Status tone="warning" label={`${expiring} expiring`} /> : null,
  )
}

export function instanceSummary(version: Snapshot<VersionResponse>, updates: Snapshot<UpdatesOverview> | null): ReactNode | undefined {
  if (!version.data && !version.error) return undefined
  const running = version.data ? `Kubeify ${version.data.version}` : null
  const data = updates?.data
  const state = data?.active_run ? <Status tone="progress" label="Updating" /> : data?.available ? <Status tone="warning" label={`${data.available.version} available`} /> : data?.discovery_enabled ? "Up to date" : null
  if (!running && !state) return <span className={styles.quiet}>Couldn’t load</span>
  return joined(running, state)
}

// Settings' index: each organization page with what's in it now, and Kubeify's own settings for Kubeify admins.
export function SettingsOverviewScreen() {
  const { org, permissions, instanceAdmin } = useWorkspace()
  const orgId = org?.id
  const can = permissions.can
  const members = useApi<ItemList<Membership>>(orgId ? `/orgs/${orgId}/members` : null)
  const invites = useApi<ItemList<Invite>>(orgId && can("member:manage") ? `/orgs/${orgId}/invites` : null)
  const github = useApi<ItemList<GithubApp>>(orgId ? `/orgs/${orgId}/github/apps` : null)
  const channels = useApi<ChannelList>(orgId && can("notification:manage") ? `/orgs/${orgId}/notification-channels` : null)
  const certs = useApi<{ items: Certificate[] }>(orgId ? `/orgs/${orgId}/certificates` : null)
  const cloudflare = useApi<CloudflareConnectionList>(orgId && can("provider:manage") ? `/orgs/${orgId}/cloudflare-connections` : null)
  const registry = useApi<OrgRegistry>(orgId && can("provider:manage") ? `/orgs/${orgId}/registry` : null)
  const version = useApi<VersionResponse>(instanceAdmin ? "/version" : null)
  const updates = useApi<UpdatesOverview>(instanceAdmin ? "/instance/updates" : null)

  const items = visibleItems(orgSettings.items, can)
  // The side list is hidden on phones, so the rows carry its attention dots: each place's own, and the
  // instance's pages together on its row.
  const entries = useAttentionEntries()
  const summaries: Record<string, ReactNode | undefined> = {
    "/settings/members": summarize(members, (data) => {
      const people = new Set(data.items.map((item) => item.user.id)).size
      const pending = invites.data?.items.filter((invite) => invite.status === "pending").length ?? 0
      return joined(plural(people, "person", "people"), pending > 0 ? plural(pending, "pending invite") : null)
    }),
    "/settings/integrations/github": summarize(github, (data) => githubSummary(data.items)),
    "/settings/notifications": summarize(channels, (data) => {
      if (data.channels.length === 0) return "No channels"
      const failing = data.channels.filter((channel) => (channel.consecutive_failures ?? 0) > 0 || channel.disabled_reason).length
      return joined(plural(data.channels.length, "channel"), failing > 0 ? <Status tone="warning" label={`${failing} failing`} /> : null)
    }),
    "/settings/certificates": summarize(certs, (data) => certificatesSummary(data.items)),
    "/settings/cloudflare": summarize(cloudflare, (data) => {
      if (data.items.length === 0) return "Not connected"
      const troubled = data.items.filter((item) => item.status === "failed" || item.status === "error" || item.status === "limited").length
      return joined(plural(data.items.length, "connection"), troubled > 0 ? <Status tone="warning" label={`${troubled} ${troubled === 1 ? "needs" : "need"} attention`} /> : null)
    }),
    "/settings/registry": summarize(registry, (data) => (data.mode === "external" && data.external_url ? joined("External registry", <span className="mono">{data.external_url}</span>) : "Kubeify’s registry")),
  }

  const rows: OverviewRow[] = [
    ...(org ? [{ link: linkTo({ to: "/settings/org" }), name: "Organization", summary: <span translate="no">{org.name}</span> }] : []),
    ...items
      .filter((item) => item.to !== "/settings")
      .map((item) => ({
        link: linkTo({ to: item.to }),
        name: item.label,
        // Pages grouped under one entry say what they hold.
        summary: item.to in summaries ? summaries[item.to] : item.tabs ? joined(...item.tabs.map((tab) => tab.label)) : null,
        attention: pathMark(entries, item.to, { also: [...(item.also ?? []), ...(item.tabs ?? []).map((tab) => tab.to)] }),
      })),
    ...(instanceAdmin ? [{ link: linkTo({ to: instanceHome }), name: "Kubeify", summary: instanceSummary(version, updates.error ? null : updates), attention: pathMark(entries, "/settings/instance") }] : []),
  ]

  return (
    <>
      <PageHeader title="Settings" />
      <SettingsBody>
        <OverviewRows label="Organization settings" rows={rows} />
      </SettingsBody>
    </>
  )
}
