// The Phase 2 server screens rendered from their real components with sample data, for review and
// screenshots before any server has joined. Nothing here talks to the API.
import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs, SERVER_TABS, tabsFrom } from "@/components/ui/resource-tabs"
import { Status } from "@/components/ui/status"
import type { HostFacts, Server, ServerEvent, ServerFirewall, ServerMesh, ServerMetrics } from "@/lib/api/types"
import { plural } from "@/lib/format"
import { serverStatus } from "@/features/servers/model"
import { ServerOverview } from "@/features/servers/server-overview"
import { ServerHeader } from "@/features/servers/server-screen"
import { ServersTable } from "@/features/servers/servers-table"
import { useNow } from "@/lib/clock"
import { linkTo } from "@/lib/links"
import { SampleTag } from "../sample-tag"

export const sampleRoutes = {
  pool: linkTo({ to: "/_gallery/screens/server-pool" }),
  host: linkTo({ to: "/_gallery/screens/server-host" }),
}

const GB = 1e9
const MIN = 60_000

function iso(now: number, ago: number): string {
  return new Date(now - ago).toISOString()
}

function facts(over: Partial<HostFacts> & { cores: number; memory: number; disk: number }): HostFacts {
  return {
    hostname: over.hostname ?? "host",
    agent_version: "0.2.0",
    os: { id: "debian", version: "13", pretty_name: "Debian GNU/Linux 13 (trixie)", kernel: "6.12.48+deb13-amd64", arch: "x86_64", cgroup_version: 2 },
    cpu_model: "AMD EPYC 9454P",
    cpu_cores: over.cores,
    memory_total_bytes: over.memory,
    memory_available_bytes: over.memory / 2,
    disk_total_bytes: over.disk,
    disk_available_bytes: over.disk / 2,
    uptime_seconds: 86_400 * 23 + 3600 * 4,
    docker: {
      state: "running",
      version: "29.1.3",
      api_version: "1.52",
      storage_driver: "overlay2",
      root_dir: "/var/lib/docker",
      containers_running: 14,
      containers_total: 17,
      images: 31,
      containerd_version: "2.2.0",
      error: "",
    },
    time_sync: "synchronized",
    time_sync_service: "systemd-timesyncd",
    ...over,
  }
}

function sample(now: number, at: number, cpu: number, memory: [number, number], disk: [number, number], docker: number | null): ServerMetrics {
  return {
    at: iso(now, at),
    cpu_percent: cpu,
    load_1: cpu / 25,
    memory_total_bytes: memory[1],
    memory_available_bytes: memory[1] - memory[0],
    disk_total_bytes: disk[1],
    disk_available_bytes: disk[1] - disk[0],
    docker_disk_bytes: docker,
    docker_reclaimable_bytes: docker === null ? null : docker * 0.38,
  }
}

function server(now: number, base: Partial<Server> & Pick<Server, "id" | "name">, f: HostFacts | null, m: ServerMetrics | null): Server {
  return {
    status: "online",
    is_control_plane: false,
    labels: {},
    purpose: "apps",
    hostname: base.name,
    agent_version: "0.2.0",
    os_id: "debian",
    os_version: "13",
    arch: "x86_64",
    enrolled_from: "203.0.113.11",
    enrolled_at: iso(now, 86_400_000 * 31),
    cert_not_after: iso(now, -86_400_000 * 58),
    last_seen_at: iso(now, 4000),
    connected_since: iso(now, 86_400_000 * 6),
    connected_to: "0193b3f2-4c1e-7a65-9a1e-2f4d8c9b7e10",
    facts: f,
    facts_at: iso(now, 6 * MIN),
    metrics: m,
    removed_at: null,
    build: { concurrency: null, effective_concurrency: 2, running: 0, cpus: null, memory_mb: null, platform: "linux/amd64", emulated_platforms: [] },
    tailscale: { state: "not_installed", version: null, addresses: [], dns_name: null, message: null },
    ...base,
  }
}

export function samplePool(now: number): Server[] {
  return [
    server(
      now,
      { id: "0193b3f2-0001-7000-8000-000000000001", name: "ams-1", is_control_plane: true, labels: { zone: "ams" } },
      facts({ hostname: "ams-1", cores: 4, memory: 8 * GB, disk: 160 * GB }),
      sample(now, 30_000, 31, [4.6 * GB, 8 * GB], [66 * GB, 160 * GB], 21 * GB),
    ),
    server(
      now,
      { id: "0193b3f2-0002-7000-8000-000000000002", name: "ams-2", labels: { zone: "ams" }, purpose: "builds", enrolled_from: "203.0.113.12" },
      facts({ hostname: "ams-2", cores: 8, memory: 16 * GB, disk: 320 * GB }),
      sample(now, 42_000, 58, [9.9 * GB, 16 * GB], [140 * GB, 320 * GB], 96 * GB),
    ),
    server(
      now,
      { id: "0193b3f2-0003-7000-8000-000000000003", name: "fra-1", labels: { zone: "fra" }, enrolled_from: "198.51.100.7", tailscale: { state: "ready", version: "1.94.2", addresses: ["100.101.102.103", "fd7a:115c:a1e0::1234:5678"], dns_name: "fra-1.tail1a2b3.ts.net", message: null } },
      facts({ hostname: "fra-1", cores: 2, memory: 4 * GB, disk: 40 * GB }),
      sample(now, 25_000, 12, [1.4 * GB, 4 * GB], [35.2 * GB, 40 * GB], 18.4 * GB),
    ),
    server(
      now,
      {
        id: "0193b3f2-0004-7000-8000-000000000004",
        name: "lon-1",
        status: "offline",
        labels: { zone: "lon" },
        last_seen_at: iso(now, 12 * MIN),
        connected_since: null,
        connected_to: null,
        enrolled_from: "192.0.2.40",
      },
      facts({ hostname: "lon-1", cores: 2, memory: 4 * GB, disk: 80 * GB }),
      sample(now, 13 * MIN, 9, [1.1 * GB, 4 * GB], [22 * GB, 80 * GB], 6 * GB),
    ),
  ]
}

// A steady day with a nightly build spike and disk creeping up, every 5 minutes.
function history(now: number, latest: ServerMetrics): ServerMetrics[] {
  const points: ServerMetrics[] = []
  const steps = 288
  for (let index = steps; index >= 0; index -= 1) {
    const hour = (index * 5) / 60
    const wave = Math.sin(index / 9) * 4 + Math.sin(index / 3.1) * 2
    const spike = hour > 6 && hour < 7.2 ? 38 : 0
    const cpu = Math.max(2, Math.min(97, 10 + wave + spike + (index % 17 === 0 ? 9 : 0)))
    const memUsed = latest.memory_total_bytes * (0.3 + 0.03 * Math.sin(index / 20) + (spike ? 0.09 : 0))
    const diskUsed = (latest.disk_total_bytes - latest.disk_available_bytes) * (0.97 + (0.03 * (steps - index)) / steps)
    const docker = (latest.docker_disk_bytes ?? 0) * (0.95 + (0.05 * (steps - index)) / steps)
    points.push(sample(now, index * 5 * MIN, cpu, [memUsed, latest.memory_total_bytes], [diskUsed, latest.disk_total_bytes], docker))
  }
  return points
}

function events(now: number): ServerEvent[] {
  return [
    { id: 44, kind: "cert_superseded", message: "Refused an attempt from 192.0.2.66 to open a stream with a superseded certificate.", at: iso(now, 86_400_000 * 2) },
    { id: 41, kind: "online", message: "Connected to the main Kubeify server.", at: iso(now, 86_400_000 * 6) },
    { id: 40, kind: "offline", message: "No heartbeat for 90 seconds.", at: iso(now, 86_400_000 * 6 + 14 * MIN) },
    { id: 33, kind: "cert_renewed", message: "Certificate renewed, valid for 90 days.", at: iso(now, 86_400_000 * 9) },
    { id: 2, kind: "online", message: "Connected to the main Kubeify server.", at: iso(now, 86_400_000 * 31 - MIN) },
    { id: 1, kind: "enrolled", message: "Joined with a join command from 198.51.100.7.", at: iso(now, 86_400_000 * 31) },
  ]
}

const mesh = (now: number): ServerMesh => ({
  provider: "wireguard",
  overlay_ip: "10.210.0.3",
  public_key: "q0Zp3yVd6xUe0VwX8m0yWc8c7pPpFQKq6Y1o0kq9Gm4=",
  rotation_stage: null,
  rotation_requested: false,
  last_rotated_at: iso(now, 86_400_000 * 12),
  endpoints: ["198.51.100.7:51820"],
  observed_ips: ["198.51.100.7"],
  revision: 18,
  applied_revision: 18,
  in_sync: true,
  relay_in_use: true,
  reported_at: iso(now, 40_000),
  report: null,
  control_endpoint_public: false,
  control_route_healthy: true,
  control_route_problem: null,
  peers: [
    { server_id: "0193b3f2-0001-7000-8000-000000000001", name: "ams-1", public_key: "a", endpoint: "203.0.113.11:51820", last_handshake: iso(now, 42_000), handshake_age_secs: 42, relayed: false, allowed_ips: ["10.210.0.1/32"], rx_bytes: 1, tx_bytes: 1 },
    { server_id: "0193b3f2-0002-7000-8000-000000000002", name: "ams-2", public_key: "b", endpoint: "203.0.113.12:51820", last_handshake: iso(now, 97_000), handshake_age_secs: 97, relayed: false, allowed_ips: ["10.210.0.2/32"], rx_bytes: 1, tx_bytes: 1 },
    { server_id: "0193b3f2-0004-7000-8000-000000000004", name: "lon-1", public_key: "c", endpoint: "127.0.0.1:41641", last_handshake: iso(now, 13 * MIN), handshake_age_secs: 780, relayed: true, allowed_ips: ["10.210.0.4/32"], rx_bytes: 1, tx_bytes: 1 },
  ],
})

const ruleset = `table inet kubeify {
  chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept
    iif "lo" accept
    iifname "kubeify0" accept
    tcp dport { 80, 443 } accept
    udp dport 51820 ip saddr { 203.0.113.11, 203.0.113.12, 192.0.2.40 } accept
    meta l4proto { icmp, ipv6-icmp } accept
  }
}`

const firewall = (now: number): ServerFirewall => ({
  reported_at: iso(now, 40_000),
  last_error: null,
  control_endpoint_public: false,
  report: {
    managed: true,
    backend: "nftables",
    ruleset,
    applied_at: iso(now, 86_400_000 * 2),
    drift: true,
    drift_detail: "+ tcp dport 8080 accept",
    error: "",
    pending: false,
    pending_deadline: null,
  },
})

export function ServerPoolSample() {
  const now = useNow(5000)
  const pool = useMemo(() => samplePool(now), [now])
  const look = pool.filter((item) => serverStatus(item, now).rank <= 1).length
  if (!now) return null
  return (
    <>
      <PageHeader
        title="Servers"
        topbarEnd={<SampleTag />}
        meta={
          <>
            <span>{plural(pool.length, "server")}</span>
            <span>
              <Status tone="warning" label={`${look} ${look === 1 ? "needs" : "need"} attention`} />
            </span>
            <span>Updated just now</span>
          </>
        }
        actions={
          <Button variant="primary">Add server</Button>
        }
      />
      <ServersTable servers={pool} now={now} linkFor={() => sampleRoutes.host} />
    </>
  )
}

export function ServerHostSample() {
  const now = useNow(5000)
  const [tab, setTab] = useState("overview")
  const pool = useMemo(() => samplePool(now), [now])
  const host = pool[2]!
  const metrics = useMemo(() => history(now, host.metrics!), [now, host])
  if (!now) return null
  return (
    <>
      <ServerHeader server={host} now={now} updatedAt={now} topbarEnd={<SampleTag />} />
      <ResourceTabs label={host.name} tabs={tabsFrom(SERVER_TABS)} value={tab} onValueChange={setTab}>
        {(value) =>
          value !== tab ? null : value === "overview" ? (
            <ServerOverview
              server={host}
              now={now}
              metrics={{ data: metrics }}
              events={{ data: events(now) }}
              mesh={{ data: mesh(now) }}
              firewall={{ data: firewall(now) }}
              onPing={() => new Promise((resolve) => setTimeout(() => resolve({ round_trip_ms: 38 }), 300))}
              onRotateKey={() => new Promise((resolve) => setTimeout(resolve, 300))}
              pool={pool}
              purposeLink={sampleRoutes.host}
            />
          ) : (
            <p>Apps, updates, the server terminal and settings are shown on a real server.</p>
          )
        }
      </ResourceTabs>
    </>
  )
}

