import type { Tone } from "@/components/ui/status"
import type { CreatedJoinToken, Server, ServerMetrics } from "@/lib/api/types"

export const POLL_MS = 10_000

export const DISK_WARN = 0.85
export const MEMORY_WARN = 0.9
const CERT_WARN_DAYS = 7

export interface ServerStatus {
  tone: Tone
  label: string
  detail?: string
  // Sort rank: things that need a look first.
  rank: number
}

export function used(total: number, available: number): number {
  return total > 0 ? Math.min(1, Math.max(0, (total - available) / total)) : 0
}

export function diskRatio(metrics: ServerMetrics): number {
  return used(metrics.disk_total_bytes, metrics.disk_available_bytes)
}

export function memoryRatio(metrics: ServerMetrics): number {
  return used(metrics.memory_total_bytes, metrics.memory_available_bytes)
}

const pct = (ratio: number) => `${Math.round(ratio * 100)}%`

export function duration(ms: number): string {
  const minutes = Math.max(1, Math.round(ms / 60_000))
  if (minutes < 60) return `${minutes} min`
  const hours = Math.round(minutes / 60)
  if (hours < 48) return `${hours} h`
  return `${Math.round(hours / 24)} days`
}

// What needs a look on a connected server, most serious first.
export function warnings(server: Server, now = Date.now()): string[] {
  const out: string[] = []
  const metrics = server.metrics
  if (metrics) {
    const disk = diskRatio(metrics)
    if (disk >= DISK_WARN) out.push(`disk ${pct(disk)} full`)
    const memory = memoryRatio(metrics)
    if (memory >= MEMORY_WARN) out.push(`memory ${pct(memory)} used`)
  }
  const docker = server.facts?.docker.state
  if (docker === "not_responding") out.push("Docker not responding")
  if (docker === "not_installed") out.push("Docker not installed")
  if (server.facts?.time_sync === "not_synchronized") out.push("clock not synchronized")
  if (server.cert_not_after) {
    const left = new Date(server.cert_not_after).getTime() - now
    if (left < CERT_WARN_DAYS * 86_400_000) out.push(left <= 0 ? "connection certificate expired" : `connection certificate expires in ${duration(left)}`)
  }
  return out
}

export function serverStatus(server: Server, now = Date.now()): ServerStatus {
  if (server.removed_at || server.status === "removed") return { tone: "idle", label: "Removed", rank: 5 }
  if (server.status === "pending") return { tone: "pending", label: "Waiting to connect", rank: 2 }
  if (server.status === "offline") {
    const since = server.last_seen_at ? now - new Date(server.last_seen_at).getTime() : null
    return { tone: "danger", label: since !== null && since > 0 ? `Offline for ${duration(since)}` : "Offline", rank: 0 }
  }
  const [first, ...rest] = warnings(server, now)
  if (first) return { tone: "warning", label: "Warning", detail: rest.length > 0 ? `${first} (+${rest.length} more)` : first, rank: 1 }
  return { tone: "success", label: "Online", rank: 3 }
}

const units = ["B", "KB", "MB", "GB", "TB", "PB"]

export function bytes(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined) return "—"
  let n = value
  let unit = 0
  while (n >= 1000 && unit < units.length - 1) {
    n /= 1000
    unit += 1
  }
  return `${unit === 0 ? n : n.toFixed(n >= 100 ? 0 : digits)} ${units[unit]}`
}

export function uptime(seconds: number): string {
  if (seconds < 3600) return `${Math.max(1, Math.round(seconds / 60))} min`
  if (seconds < 86_400 * 2) return `${Math.round(seconds / 3600)} h`
  return `${Math.floor(seconds / 86_400)} days`
}

export function osName(server: Server): string {
  return server.facts?.os.pretty_name || osShort(server)
}

// "Debian 13" rather than "Debian GNU/Linux 13 (trixie)", for tight spots.
export function osShort(server: Server): string {
  const id = server.facts?.os.id || server.os_id
  const version = server.facts?.os.version || server.os_version
  if (!id) return "Unknown OS"
  const name = id === "rhel" ? "RHEL" : id === "opensuse-leap" ? "openSUSE Leap" : id.charAt(0).toUpperCase() + id.slice(1)
  return [name, version].filter(Boolean).join(" ")
}

export function dockerVersion(server: Server): string | null {
  const docker = server.facts?.docker
  if (!docker || docker.state !== "running" || !docker.version) return null
  return docker.version
}

// What a server is for: it runs apps (and builds them when no build server
// takes the build), or it is a dedicated build server that runs builds only.
export type ServerPurpose = Server["purpose"]

export const PURPOSE_OPTIONS: { value: ServerPurpose; label: string; description: string }[] = [
  { value: "apps", label: "Runs apps", description: "Runs apps, databases and scheduled jobs. Also builds them while no build server is online." },
  { value: "builds", label: "Dedicated build server", description: "Builds apps for every server, first in line, and runs nothing else." },
]

// Where this server's apps are built, in words: "On build-1 (build server)", "Here", or, for a build server, everyone's.
export function buildsLine(server: Pick<Server, "id" | "purpose">, servers: readonly Pick<Server, "id" | "name" | "purpose" | "status" | "removed_at">[] | undefined): string {
  if (server.purpose === "builds") return "Builds for every server, first in line"
  if (!servers) return "Here, unless a build server is online"
  const online = servers.filter((other) => other.id !== server.id && other.purpose === "builds" && other.status === "online" && !other.removed_at)
  if (online.length === 1) return `On ${online[0]!.name} (build server)`
  if (online.length > 1) return `On a build server (${online.length} online)`
  return "Here, on this server"
}

export function isBuildServer(server: Pick<Server, "purpose">): boolean {
  return server.purpose === "builds"
}

// Labels are key=value pairs: "zone=ams tier=edge".
export type Labels = Record<string, string>

export function labelText(key: string, value: string): string {
  return value ? `${key}=${value}` : key
}

export function labelList(labels: Labels): string[] {
  return Object.entries(labels)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => labelText(key, value))
}

export function parseLabel(text: string): [string, string] | null {
  const trimmed = text.trim()
  if (!trimmed) return null
  const at = trimmed.indexOf("=")
  return at < 0 ? [trimmed, ""] : [trimmed.slice(0, at).trim(), trimmed.slice(at + 1).trim()]
}

export function sameLabels(a: Labels, b: Labels): boolean {
  const ak = Object.keys(a)
  return ak.length === Object.keys(b).length && ak.every((key) => key in b && a[key] === b[key])
}

// Why this address, in plain words (the API's sentence names the setting and the proxy in its own terms).
export function joinReason(token: Pick<CreatedJoinToken, "join_address_source" | "join_address_reason">): string {
  switch (token.join_address_source) {
    case "requested":
      return "The address chosen when the command was made."
    case "configured":
      return "The join address set in Kubeify’s settings."
    case "public_address":
      return "The main Kubeify server’s public address, because your dashboard address goes through Cloudflare’s proxy and servers can’t join through it."
    case "panel_domain":
      return /Cloudflare/.test(token.join_address_reason)
        ? "Your dashboard address, but it goes through Cloudflare’s proxy and servers can’t join through it. Set the main Kubeify server’s public address in its settings, or change --server in the command."
        : "Your dashboard address."
    default:
      return token.join_address_reason
  }
}
