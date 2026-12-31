import { useId, useState, type ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { DiffView } from "@/components/ui/diff-view"
import { Disclosure } from "@/components/ui/disclosure"
import { ConfirmDialog } from "@/components/ui/dialog"
import { UsageMeter } from "@/components/ui/meter"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { Sparkline } from "@/components/ui/sparkline"
import { Status, type Tone } from "@/components/ui/status"
import { tailscaleStateProblem } from "@/features/resources/tailscale"
import { TailscaleFix } from "@/features/resources/tailscale-parts"
import { errorMessage } from "@/lib/api/messages"
import type { FirewallReport, MeshPeer, PingResult, Server, ServerEvent, ServerFirewall, ServerMesh, ServerMetrics, TailscaleState } from "@/lib/api/types"
import { formatDate, formatDateTime, formatRelative, formatTimestamp } from "@/lib/format"
import type { AppLink } from "@/lib/links"
import { buildsLine, bytes, DISK_WARN, diskRatio, duration, isBuildServer, MEMORY_WARN, memoryRatio, uptime, warnings } from "./model"
import { MANAGE_REASON } from "./access"
import { ago, UpdatedAgo } from "./parts"
import styles from "./servers.module.css"

const none = <span className={styles.faint}>—</span>

// Each network block is loaded separately; absent means the person can't see it.
export interface Loaded<T> {
  data?: T
  error?: unknown
  loading?: boolean
  // When the data was last fetched (shown so a panel below the fold never looks live when it isn't).
  updatedAt?: number
}

// "Updated 30 s ago", or "couldn't refresh" when the last poll failed but older data is shown.
function freshness<T>(loaded: Loaded<T>): ReactNode {
  return loaded.updatedAt ? <UpdatedAgo at={loaded.updatedAt} failed={Boolean(loaded.error)} /> : undefined
}

export interface ServerOverviewProps {
  server: Server
  now: number
  metrics: Loaded<ServerMetrics[]>
  events: Loaded<ServerEvent[]>
  mesh?: Loaded<ServerMesh>
  firewall?: Loaded<ServerFirewall>
  onPing?: () => Promise<PingResult>
  // Absent when the person can't rotate mesh keys.
  onRotateKey?: () => Promise<void>
  // The pool, to say which build server builds this one's apps. Unknown: a hedged line.
  pool?: readonly Server[]
  // The Purpose setting, for people who may change it.
  purposeLink?: AppLink
}

const gb = (value: number) => bytes(value)
const percent = (value: number) => `${Math.round(value)}%`

function UsageRow({ meter, history }: { meter: ReactNode; history?: ReactNode }) {
  return (
    <div className={styles.usageRow}>
      {meter}
      {history}
    </div>
  )
}

function Usage({ server, history }: { server: Server; history: Loaded<ServerMetrics[]> }) {
  const latest = server.metrics
  const samples = history.data ?? []
  const spark = (label: string, pick: (sample: ServerMetrics) => number, max: number, format: (value: number) => string) =>
    samples.length >= 2 ? <Sparkline label={`${label} over the last 24 hours`} points={samples.map((sample) => ({ at: sample.at, value: pick(sample) }))} max={max} format={format} /> : null

  if (!latest) {
    return (
      <Section id="usage" title="Usage">
        <p className={styles.quiet}>No usage yet. It appears within a minute of the server connecting.</p>
      </Section>
    )
  }
  const cores = server.facts?.cpu_cores
  const dockerShare = latest.docker_disk_bytes ?? null
  return (
    <Section id="usage" title="Usage" description="now and the last 24 hours">
      <div className={styles.usage}>
        <UsageRow
          meter={<UsageMeter label="CPU" value={Math.round(latest.cpu_percent)} max={100} capacity={cores ? `${cores} cores` : undefined} note={`Load ${latest.load_1.toFixed(2)}`} />}
          history={spark("CPU", (sample) => sample.cpu_percent, 100, percent)}
        />
        <UsageRow
          meter={
            <UsageMeter
              label="Memory"
              value={Number(((latest.memory_total_bytes - latest.memory_available_bytes) / 1e9).toFixed(1))}
              max={Number((latest.memory_total_bytes / 1e9).toFixed(1))}
              unit="GB"
              warnAt={MEMORY_WARN}
              dangerAt={0.97}
            />
          }
          history={spark("Memory", (sample) => memoryRatio(sample) * 100, 100, percent)}
        />
        <UsageRow
          meter={
            <UsageMeter
              label="Disk"
              value={Number(((latest.disk_total_bytes - latest.disk_available_bytes) / 1e9).toFixed(1))}
              max={Number((latest.disk_total_bytes / 1e9).toFixed(1))}
              unit="GB"
              warnAt={DISK_WARN}
              dangerAt={0.95}
            />
          }
          history={spark("Disk", (sample) => diskRatio(sample) * 100, 100, percent)}
        />
        <UsageRow
          meter={
            dockerShare === null ? (
              <div className={styles.unmeasured}>
                <span className={styles.unmeasuredLabel}>Docker data</span>
                <span className={styles.quiet}>Not measured yet</span>
              </div>
            ) : (
              <UsageMeter
                label="Docker data"
                value={Number((dockerShare / 1e9).toFixed(1))}
                max={Number((latest.disk_total_bytes / 1e9).toFixed(1))}
                unit="GB"
                warnAt={0.6}
                dangerAt={0.8}
                note={latest.docker_reclaimable_bytes ? `${gb(latest.docker_reclaimable_bytes)} unused (images, stopped containers, build cache)` : undefined}
              />
            )
          }
          history={dockerShare === null ? null : spark("Docker data", (sample) => sample.docker_disk_bytes ?? 0, latest.disk_total_bytes, gb)}
        />
      </div>
    </Section>
  )
}

function timeSync(server: Server): ReactNode {
  const facts = server.facts
  if (!facts) return none
  const service = facts.time_sync_service ? ` (${facts.time_sync_service})` : ""
  if (facts.time_sync === "synchronized") return `In sync${service}`
  if (facts.time_sync === "not_synchronized") return <Status tone="warning" label="Not in sync" detail={facts.time_sync_service || undefined} />
  return <span className={styles.muted}>Unknown</span>
}

function docker(server: Server): ReactNode {
  const d = server.facts?.docker
  if (!d) return none
  if (d.state === "running") {
    return (
      <span>
        <span className="mono">{d.version}</span>
        <span className={styles.muted}>
          {" "}
          · {d.containers_running} of {d.containers_total} containers running · {d.storage_driver}
        </span>
      </span>
    )
  }
  const label = d.state === "not_installed" ? "Not installed" : d.state === "not_responding" ? "Not responding" : "Unknown"
  return <Status tone={d.state === "unknown" ? "idle" : "warning"} label={label} detail={d.error || undefined} />
}

function SystemFacts({ server }: { server: Server }) {
  const facts = server.facts
  const items: DetailItem[] = [
    { term: "Computer name", value: <span className="mono">{server.hostname}</span> },
    { term: "Operating system", value: facts?.os.pretty_name || [server.os_id, server.os_version].filter(Boolean).join(" ") || none },
    { term: "Kernel", value: facts ? <span className="mono">{facts.os.kernel}</span> : none },
    { term: "Architecture", value: <span className="mono">{server.arch}</span> },
    { term: "CPU", value: facts ? `${facts.cpu_cores} cores${facts.cpu_model ? `, ${facts.cpu_model}` : ""}` : none },
    { term: "Memory", value: facts ? bytes(facts.memory_total_bytes) : none },
    { term: "Disk", value: facts ? `${bytes(facts.disk_total_bytes)}, main disk` : none },
    { term: "Docker", value: docker(server) },
    { term: "containerd", value: facts?.docker.containerd_version ? <span className="mono">{facts.docker.containerd_version}</span> : none },
    { term: "Resource limits", value: facts?.os.cgroup_version ? `cgroups v${facts.os.cgroup_version}` : none },
    { term: "Clock", value: timeSync(server) },
    { term: "Kubeify agent", value: <span className="mono">{server.agent_version}</span> },
  ]
  return (
    <Section id="host" title="System" description={server.facts_at ? `checked ${formatRelative(server.facts_at).toLowerCase()}` : undefined}>
      <DetailList items={items} termWidth="9rem" label="System facts" />
    </Section>
  )
}

function PingAction({ onPing }: { onPing: () => Promise<PingResult> }) {
  const [state, setState] = useState<{ pending: boolean; text?: string; failed?: boolean }>({ pending: false })
  return (
    <span className={styles.ping}>
      <span role="status" className={state.failed ? styles.error : styles.muted}>
        {state.text}
      </span>
      <Button
        size="sm"
        pending={state.pending}
        onClick={async () => {
          setState({ pending: true, text: "Testing…" })
          try {
            const result = await onPing()
            setState({ pending: false, text: `Answered in ${result.round_trip_ms} ms` })
          } catch (caught) {
            setState({ pending: false, text: errorMessage(caught), failed: true })
          }
        }}
      >
        Test connection
      </Button>
    </span>
  )
}

function Connection({ server, now, onPing }: { server: Server; now: number; onPing?: () => Promise<PingResult> }) {
  const certLeft = server.cert_not_after ? new Date(server.cert_not_after).getTime() - now : null
  const items: DetailItem[] = [
    {
      term: "Last seen",
      value: server.last_seen_at ? (
        <time dateTime={server.last_seen_at} title={formatTimestamp(server.last_seen_at)}>
          {server.status === "online" ? ago(now - new Date(server.last_seen_at).getTime()).replace(/^just now$/, "Just now") : formatRelative(server.last_seen_at, now)}
        </time>
      ) : (
        "Never"
      ),
    },
    {
      term: "Connected",
      value: server.connected_since && server.status === "online" ? `for ${duration(now - new Date(server.connected_since).getTime())}` : <span className={styles.muted}>No</span>,
    },
    { term: "Uptime", value: server.facts ? uptime(server.facts.uptime_seconds) : none },
    {
      term: "Certificate",
      value:
        certLeft === null ? (
          none
        ) : certLeft < 7 * 86_400_000 ? (
          <Status tone={certLeft <= 0 ? "danger" : "warning"} label={certLeft <= 0 ? "Expired" : `Expires in ${duration(certLeft)}`} detail={formatDate(server.cert_not_after)} />
        ) : (
          <span>
            Valid until {formatDate(server.cert_not_after)}
            <span className={styles.muted}> · renews itself</span>
          </span>
        ),
    },
    { term: "Joined", value: <span>{formatDateTime(server.enrolled_at)}{server.enrolled_from ? <span className={styles.muted}> from <span className="mono">{server.enrolled_from}</span></span> : null}</span> },
    { term: "Server ID", value: <Copyable value={server.id} display={server.id.slice(0, 8)} label="server ID" /> },
  ]
  return (
    <Section id="connection" title="Connection" actions={onPing && server.status === "online" ? <PingAction onPing={onPing} /> : undefined}>
      <DetailList items={items} termWidth="7rem" label="Connection" />
    </Section>
  )
}

// What happened, in plain words. `tone` marks the ones worth a look; security events (someone used an
// outdated certificate, a key or address was refused) get the warning or danger tone.
export const eventNames: Record<string, { label: string; tone?: "warning" | "danger" }> = {
  enrolled: { label: "Server joined" },
  online: { label: "Server connected" },
  offline: { label: "Server disconnected", tone: "warning" },
  cert_renewed: { label: "Connection certificate renewed" },
  cert_expiring: { label: "Connection certificate expires soon", tone: "warning" },
  cert_renew_refused: { label: "Certificate renewal refused", tone: "warning" },
  cert_superseded: { label: "Outdated certificate refused", tone: "danger" },
  agent_warning: { label: "Warning from the server", tone: "warning" },
  mesh_error: { label: "Private network down", tone: "warning" },
  mesh_key_rotated: { label: "Private network key changed" },
  mesh_key_rejected: { label: "Private network key refused", tone: "danger" },
  mesh_endpoint_rejected: { label: "Private network address ignored", tone: "warning" },
  mesh_address_rejected: { label: "Tailscale address refused", tone: "warning" },
  mesh_auth_key_sent: { label: "Tailscale sign-in key sent" },
  pending_expired: { label: "Removed because it never connected", tone: "warning" },
  dedication_conflict: { label: "Another organization’s apps are on a server reserved for one organization", tone: "warning" },
  removed: { label: "Server removed" },
  decommissioned: { label: "Kubeify agent stopped" },
}

function eventLabel(kind: string): { label: string; tone?: "warning" | "danger" } {
  return eventNames[kind] ?? { label: capitalize(kind.replaceAll("_", " ")) }
}

const eventColumns: Column<ServerEvent>[] = [
  {
    key: "event",
    header: "What happened",
    cell: (row) => {
      const { label, tone } = eventLabel(row.kind)
      return <StackedCell primary={tone ? <Status tone={tone} label={label} /> : label} secondary={row.message || undefined} />
    },
  },
  {
    key: "at",
    header: "When",
    cell: (row) => (
      <time dateTime={row.at} title={formatTimestamp(row.at)}>
        {formatRelative(row.at)}
      </time>
    ),
    muted: true,
    align: "end",
    sortValue: (row) => row.at,
  },
]

function Events({ events }: { events: Loaded<ServerEvent[]> }) {
  return (
    <Section id="events" title="Recent events" description={freshness(events)}>
      {events.error && !events.data ? (
        <p className={styles.error}>Couldn’t load events. {errorMessage(events.error)}</p>
      ) : (
        <DataTable label="Recent events" columns={eventColumns} rows={(events.data ?? []).slice(0, 20)} rowKey={(row) => String(row.id)} loading={events.loading && !events.data} empty="No events yet." dense />
      )}
    </Section>
  )
}

const providers: Record<string, string> = { wireguard: "WireGuard", tailscale: "Tailscale", none: "None" }

// A healthy WireGuard peer re-handshakes every two minutes; older than three means the tunnel is idle or broken.
const STALE_HANDSHAKE_SECS = 180

const capitalize = (text: string) => text.replace(/^./, (c) => c.toUpperCase())

function lastContact(peer: MeshPeer): ReactNode {
  if (peer.handshake_age_secs === null || peer.handshake_age_secs === undefined) return <span className={styles.muted}>Never</span>
  const text = capitalize(ago(peer.handshake_age_secs * 1000))
  return peer.handshake_age_secs > STALE_HANDSHAKE_SECS ? <Status tone="warning" label={text} /> : text
}

const peerColumns: Column<MeshPeer>[] = [
  {
    key: "peer",
    header: "Server",
    cell: (row) => (
      <StackedCell
        primary={<span translate="no">{row.name ?? row.server_id.slice(0, 8)}</span>}
        secondary={row.allowed_ips.length === 0 ? "Has a new key that isn’t active yet" : undefined}
      />
    ),
    sortValue: (row) => row.name ?? row.server_id,
  },
  { key: "endpoint", header: "Address", cell: (row) => (row.relayed ? <span className={styles.muted}>Through the relay</span> : <span className="mono">{row.endpoint || "—"}</span>), hideOnNarrow: true },
  { key: "handshake", header: "Last contact", cell: lastContact, sortValue: (row) => row.handshake_age_secs ?? Number.MAX_SAFE_INTEGER, align: "end" },
]

function rotation(data: ServerMesh): ReactNode {
  if (data.rotation_stage === "prepared") return <Status tone="progress" label="New key ready" detail="other servers accept both keys" />
  if (data.rotation_stage === "committed") return <Status tone="progress" label="Switched to the new key" detail="removing the old one" />
  if (data.rotation_stage) return <Status tone="progress" label="In progress" />
  if (data.rotation_requested) return <Status tone="progress" label="Requested" detail="starts within seconds" />
  return <span className={styles.muted}>Not rotating</span>
}

function RotateKey({ onRotate, blocked }: { onRotate?: () => Promise<void>; blocked?: string }) {
  const [open, setOpen] = useState(false)
  const reasonId = useId()
  const reason = onRotate ? blocked : MANAGE_REASON
  return (
    <span className={styles.ping}>
      {reason ? (
        <span id={reasonId} className={styles.muted}>
          {reason}
        </span>
      ) : null}
      <Button size="sm" disabled={Boolean(reason)} focusableWhenDisabled={Boolean(reason)} aria-describedby={reason ? reasonId : undefined} onClick={() => setOpen(true)}>
        Rotate key
      </Button>
      {onRotate ? (
        <ConfirmDialog
          open={open}
          onOpenChange={setOpen}
          title="Rotate this server’s private network key?"
          description="The server makes a new key and the other servers accept both. Then it switches over and the old key is deleted everywhere. Connections stay up throughout. It starts within about 15 seconds."
          confirmLabel="Rotate key"
          onConfirm={onRotate}
        />
      ) : null}
    </span>
  )
}

function Mesh({ mesh, onRotateKey }: { mesh: Loaded<ServerMesh>; onRotateKey?: () => Promise<void> }) {
  if (mesh.error && !mesh.data) {
    return (
      <Section id="mesh" title="Private network">
        <p className={styles.error}>Couldn’t load the private network status. {errorMessage(mesh.error)}</p>
      </Section>
    )
  }
  const fresh = freshness(mesh)
  const data = mesh.data
  if (!data) return null
  if (data.provider === "none") {
    return (
      <Section id="mesh" title="Private network" description={fresh}>
        <p className={styles.quiet}>This server isn’t on a private network. It reaches the main Kubeify server over an encrypted connection that both sides verify.</p>
      </Section>
    )
  }
  const wireguard = data.provider === "wireguard"
  const rotating = Boolean(data.rotation_stage || data.rotation_requested)
  const reportError = data.report?.error
  const items: DetailItem[] = [
    { term: "Provider", value: providers[data.provider] ?? data.provider },
    { term: "Address", value: data.overlay_ip ? <Copyable value={data.overlay_ip} label="private network address" /> : <span className={styles.muted}>Not assigned yet</span> },
    {
      term: "Settings",
      value: reportError ? <Status tone="danger" label="Failing" detail={reportError} /> : data.in_sync ? "Up to date" : <Status tone="progress" label="Updating" />,
    },
    { term: "Relay", value: data.relay_in_use ? "Used by some servers" : <span className={styles.muted}>Not needed</span> },
  ]
  if (wireguard) {
    items.push(
      { term: "Key rotation", value: rotation(data) },
      {
        term: "Last rotated",
        value: data.last_rotated_at ? (
          <time dateTime={data.last_rotated_at} title={formatTimestamp(data.last_rotated_at)}>
            {formatRelative(data.last_rotated_at)}
          </time>
        ) : (
          <span className={styles.muted}>Never</span>
        ),
      },
    )
  }
  items.push({ term: "Last report", value: data.reported_at ? formatRelative(data.reported_at) : <span className={styles.muted}>Not yet</span> })
  return (
    <Section id="mesh" title="Private network" description={fresh} actions={wireguard ? <RotateKey onRotate={onRotateKey} blocked={rotating ? "A rotation is in progress." : undefined} /> : undefined}>
      <div className={styles.blocks}>
        <DetailList items={items} termWidth="7rem" label="Private network" />
        {data.peers.length > 0 ? (
          <DataTable label="Other servers on the private network" columns={peerColumns} rows={data.peers} rowKey={(row) => `${row.server_id}-${row.public_key}`} defaultSort={{ key: "peer", direction: "ascending" }} dense />
        ) : (
          <p className={styles.quiet}>No other servers yet.</p>
        )}
      </div>
    </Section>
  )
}

const tailscaleStates: Record<TailscaleState, { tone: Tone; label: string }> = {
  ready: { tone: "success", label: "Ready" },
  not_installed: { tone: "idle", label: "Not installed" },
  logged_out: { tone: "warning", label: "Not running" },
  too_old: { tone: "warning", label: "Too old" },
  conflict: { tone: "warning", label: "Ports in use" },
  unknown: { tone: "idle", label: "Unknown" },
}

// Whether domains on this server can be Tailscale only (decision n94), and what to do when they can't. Not the private
// network above: that one is Kubeify's own and may run on Tailscale too.
function Tailscale({ server }: { server: Server }) {
  const tailscale = server.tailscale
  if (!tailscale || server.removed_at || isBuildServer(server)) return null
  const { tone, label } = tailscaleStates[tailscale.state] ?? tailscaleStates.unknown
  const problem = tailscaleStateProblem(tailscale, server.name)
  const items: DetailItem[] = [
    { term: "State", value: <Status tone={tone} label={label} detail={tailscale.version ? `version ${tailscale.version}` : undefined} /> },
    ...tailscale.addresses.map((address) => ({ term: address.includes(":") ? "IPv6 address" : "IPv4 address", value: <Copyable value={address} label={`Tailscale ${address.includes(":") ? "IPv6" : "IPv4"} address`} /> })),
    ...(tailscale.dns_name ? [{ term: "MagicDNS name", value: <Copyable value={tailscale.dns_name} label="MagicDNS name" /> }] : []),
  ]
  return (
    <Section id="tailscale" title="Tailscale" description="for domains only your Tailscale network can open">
      <div className={styles.blocks}>
        <DetailList items={items} termWidth="7rem" label="Tailscale" />
        {problem ? (
          <p className={styles.quiet}>
            {problem.problem} <TailscaleFix problem={problem} />
          </p>
        ) : null}
      </div>
    </Section>
  )
}

function firewallState(report: FirewallReport): ReactNode {
  if (report.error) return <Status tone="danger" label="Failing" detail={report.error} />
  if (!report.managed) return <span className={styles.muted}>Not managed by Kubeify</span>
  if (report.pending) return <Status tone="warning" label="Waiting for confirmation" />
  if (report.drift) return <Status tone="warning" label="Changed outside Kubeify" />
  return "Applied"
}

// The agent reports drift as "- applied" and "+ live" lines, or as an error when it couldn't read the rules.
function isRuleDiff(detail: string): boolean {
  const lines = detail.split("\n").filter(Boolean)
  return lines.length > 0 && lines.every((line) => line.startsWith("- ") || line.startsWith("+ "))
}

function DriftDiff({ detail }: { detail: string }) {
  const lines = detail.split("\n").filter(Boolean)
  const side = (sign: string) =>
    lines
      .filter((line) => line.startsWith(sign))
      .map((line) => line.slice(2))
      .join("\n")
  return <DiffView label="Kubeify’s rules → current rules" before={side("- ")} after={side("+ ")} />
}

function Firewall({ firewall }: { firewall: Loaded<ServerFirewall> }) {
  if (firewall.error && !firewall.data) {
    return (
      <Section id="firewall" title="Firewall">
        <p className={styles.error}>Couldn’t load the firewall status. {errorMessage(firewall.error)}</p>
      </Section>
    )
  }
  const report = firewall.data?.report
  if (!firewall.data) return null
  if (!report) {
    return (
      <Section id="firewall" title="Firewall">
        <p className={styles.quiet}>The server hasn’t reported its firewall yet.</p>
      </Section>
    )
  }
  const reportedAt = firewall.data.reported_at
  const items: DetailItem[] = [
    { term: "State", value: firewallState(report) },
    { term: "Firewall type", value: report.backend ? <span className="mono">{report.backend}</span> : none },
    { term: "Last applied", value: report.applied_at ? <time dateTime={report.applied_at} title={formatTimestamp(report.applied_at)}>{formatRelative(report.applied_at)}</time> : none },
    { term: "Last report", value: reportedAt ? formatRelative(reportedAt) : <span className={styles.muted}>Not yet</span> },
  ]
  return (
    <Section id="firewall" title="Firewall" description={freshness(firewall)}>
      <div className={styles.blocks}>
        <DetailList items={items} termWidth="7rem" label="Firewall" />
        {report.managed && report.drift && !report.error && isRuleDiff(report.drift_detail) ? <DriftDiff detail={report.drift_detail} /> : null}
        {report.ruleset ? (
          <Disclosure title="Firewall rules">
            <pre className={styles.code} tabIndex={0} aria-label="Firewall rules">
              <code>{report.ruleset}</code>
            </pre>
          </Disclosure>
        ) : null}
      </div>
    </Section>
  )
}

// What the server is for and where its apps build (n54).
function Purpose({ server, pool, purposeLink }: { server: Server; pool?: readonly Server[]; purposeLink?: AppLink }) {
  const items: DetailItem[] = [
    { term: "Runs", value: isBuildServer(server) ? "Builds only" : "Apps, databases and scheduled jobs" },
    { term: "Builds run", value: buildsLine(server, pool) },
  ]
  return (
    <Section
      id="purpose"
      title="What it’s for"
      actions={
        purposeLink ? (
          <Link {...purposeLink} className="link muted">
            Change
          </Link>
        ) : undefined
      }
    >
      <DetailList items={items} termWidth="7rem" label="What this server is for" />
    </Section>
  )
}

// What needs doing about the server's network and firewall, with the action. These lead the page; the details
// they point to stay behind "Technical details".
interface Problem {
  key: string
  tone: "warning" | "danger"
  title: string
  body: ReactNode
}

function networkProblems(mesh?: Loaded<ServerMesh>, firewall?: Loaded<ServerFirewall>): Problem[] {
  const out: Problem[] = []
  const m = mesh?.data
  if (m && m.provider !== "none") {
    if (m.control_endpoint_public) {
      out.push({
        key: "control-public",
        tone: "warning",
        title: "Servers still connect to Kubeify over the public internet",
        body: (
          <>
            They use the join port until the main Kubeify server is on the private network. Once its private network works, run <span className="mono">kubeify install</span> on it again.
          </>
        ),
      })
    }
    if (!m.control_route_healthy) {
      out.push({
        key: "control-route",
        tone: "danger",
        title: "Servers may not reach the main Kubeify server",
        body: (
          <>
            {m.control_route_problem ?? "The main Kubeify server hasn’t recently reported a working private network."} Run <span className="mono">kubeify status</span> on it to see why.
          </>
        ),
      })
    }
    const reportError = m.report?.error
    if (reportError) {
      out.push({ key: "mesh-error", tone: "danger", title: "The private network isn’t working on this server", body: reportError })
    }
  }
  const f = firewall?.data
  const report = f?.report
  if (f?.last_error) {
    out.push({
      key: "firewall-error",
      tone: "danger",
      title: "The last firewall change didn’t apply",
      body: `The old rules stay in place and Kubeify tries again every 30 seconds. ${f.last_error}`,
    })
  }
  if (report?.pending) {
    out.push({
      key: "firewall-pending",
      tone: "warning",
      title: "The firewall change isn’t confirmed",
      body: (
        <>
          The old rules come back
          {report.pending_deadline ? (
            <>
              {" "}
              at <time dateTime={report.pending_deadline}>{formatTimestamp(report.pending_deadline)}</time>
            </>
          ) : null}{" "}
          unless you confirm. After checking that a new SSH connection works, run <span className="mono">kubeify-agent firewall confirm</span> on the server.
        </>
      ),
    })
  }
  if (report?.managed && report.drift && !report.error) {
    out.push({
      key: "firewall-drift",
      tone: "warning",
      title: "The firewall was changed outside Kubeify",
      body: `Kubeify applies its rules again when servers join or leave, and when this server starts.${report.drift_detail && !isRuleDiff(report.drift_detail) ? ` ${report.drift_detail}` : ""} The difference is under Technical details.`,
    })
  }
  return out
}

function systemNeedsAttention(server: Server): boolean {
  const docker = server.facts?.docker.state
  return docker === "not_responding" || docker === "not_installed" || server.facts?.time_sync === "not_synchronized"
}

export function ServerOverview({ server, now, metrics, events, mesh, firewall, onPing, onRotateKey, pool, purposeLink }: ServerOverviewProps) {
  const list = server.status === "online" ? warnings(server, now) : []
  const pendingNote = server.status === "pending"
  const problems = networkProblems(mesh, firewall)
  const attention = problems.length > 0 || systemNeedsAttention(server)
  return (
    <div className={styles.overview}>
      {list.length > 1 || pendingNote || problems.length > 0 ? (
        <div className={styles.notices}>
          {list.length > 1 ? (
            <Notice tone="warning" title="Needs attention">
              {list.join("; ")}.
            </Notice>
          ) : null}
          {pendingNote ? (
            <Notice tone="pending" title="Waiting for the server to connect">
              This usually takes under a minute. If it doesn’t connect, check that Kubeify’s agent (its helper program) is running on the server.
            </Notice>
          ) : null}
          {problems.map((problem) => (
            <Notice key={problem.key} tone={problem.tone} title={problem.title}>
              {problem.body}
            </Notice>
          ))}
        </div>
      ) : null}
      <div className={styles.split}>
        <Usage server={server} history={metrics} />
        <div className={styles.stack}>
          {server.removed_at ? null : <Purpose server={server} pool={pool} purposeLink={purposeLink} />}
          <Connection server={server} now={now} onPing={onPing} />
          <Tailscale server={server} />
        </div>
      </div>
      <Events events={events} />
      <Disclosure id="technical-details" title="Technical details" summary={attention ? "Needs attention" : "Private network, firewall, system"} defaultOpen={attention}>
        <div className={styles.technical}>
          {mesh ? <Mesh mesh={mesh} onRotateKey={onRotateKey} /> : null}
          {firewall ? <Firewall firewall={firewall} /> : null}
          <SystemFacts server={server} />
        </div>
      </Disclosure>
    </div>
  )
}
