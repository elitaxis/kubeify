"use client"

import Link from "next/link"
import { useState, type ReactNode } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { Copyable, Ref } from "@/components/ui/copyable"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DeployStages } from "@/components/ui/deploy-stages"
import { RolloutProgress, strategyShort } from "@/components/ui/rollout-progress"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { FormField, SwitchField, TextInput } from "@/components/ui/forms"
import { UsageMeter } from "@/components/ui/meter"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { SecretValue } from "@/components/ui/secret-value"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ContainerList, ContainerView, DatabaseView, Deployment, DomainList, ExposureResult } from "@/lib/api/types"
import { invalidate, useApi, useNow, usePolling } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import {
  AGENT_OFFLINE,
  agentConnected,
  containerLabel,
  containerTone,
  deploymentDuration,
  deploymentStatus,
  deployStages,
  formatBytes,
  formatDuration,
  inFlight,
  shortCommit,
  shortDigest,
  deployPast,
  rolloutOf,
} from "./model"
import { ResourceRequests } from "@/features/deploy-controls/requests"
import { ResourceBackupsCard } from "@/features/backups/resource-section"
import { domainsKey, exposure, exposureLabel, isWildcard, needsDomainsForExposure, routed } from "./address"
import { KubernetesCluster, KubernetesEvents, KubernetesPods, useKubernetes } from "./kubernetes"
import { useActorName } from "./actor"
import { useResourceLinks } from "./links"
import { serverName, useResource } from "./resource-screen"
import styles from "./resources.module.css"

export function OverviewTab() {
  const { resource, servers } = useResource()
  const cluster = useKubernetes(resource.id)
  const connected = agentConnected(servers.find((server) => server.id === resource.server_id))
  const key = resource.kind === "volume" || !resource.current_deployment_id || !connected || !resource.server_id ? null : `/resources/${resource.id}/containers`
  const containers = useApi<ContainerList>(key)
  usePolling(key, 15_000)
  if (cluster.kubernetes && cluster.status) {
    // Kubernetes mode: pods instead of containers, the cluster instead of host networking.
    return (
      <OverviewView
        replicas={<KubernetesPods />}
        aside={
          <>
            <KubernetesCluster status={cluster.status} />
            <KubernetesEvents />
          </>
        }
        approvals={<ResourceRequests orgId={resource.org_id} resourceId={resource.id} />}
      />
    )
  }
  return (
    <OverviewView
      // The resource's last status report already lists its containers: show those until the live list answers.
      containers={containers.data?.status?.containers ?? (resource.status?.containers?.length ? resource.status.containers : undefined)}
      containersError={resource.current_deployment_id && !connected ? new Error(AGENT_OFFLINE) : containers.error}
      containersLoading={containers.loading && !containers.data && !resource.status?.containers?.length}
      reportedAt={containers.data?.reported_at}
      approvals={resource.kind === "volume" ? null : <ResourceRequests orgId={resource.org_id} resourceId={resource.id} />}
    />
  )
}

// The tab's content from data already loaded, so the gallery can render it with sample data.
export function OverviewView({
  containers,
  containersError,
  containersLoading = false,
  reportedAt,
  approvals,
  replicas,
  aside,
}: {
  // Kubernetes mode: the pods table and the cluster column replace containers, usage and networking.
  replicas?: ReactNode
  aside?: ReactNode
  // Open deployment requests ("Waiting for approval"); the gallery passes samples.
  approvals?: ReactNode
  containers?: ContainerView[]
  containersError?: unknown
  containersLoading?: boolean
  reportedAt?: string | null
}) {
  const { resource, deployments, database, perms } = useResource()
  const active = deployments.find((item) => inFlight(item.state))
  // Seconds matter only while a deploy runs; otherwise relative times age every 30 s.
  const now = useNow(active ? 1000 : 30_000)
  const current = deployments.find((item) => item.current)

  if (resource.kind === "volume") {
    return (
      <p className={styles.later}>
        A shared volume. Mount it from an app’s settings (Volumes, “shared”); browse its files under Settings.
      </p>
    )
  }

  return (
    <div className={styles.split}>
      <div className={styles.stack}>
        {approvals}
        {active ? <ActiveDeploy deployment={active} now={now} /> : null}
        <CurrentRelease deployment={current} now={now} />
        {replicas ?? <Replicas containers={containers} error={containersError} loading={containersLoading} reportedAt={reportedAt} />}
        {database ? <Connection database={database} /> : null}
      </div>
      <div className={styles.stack}>
        {aside ?? <Usage containers={containers} loading={containersLoading} />}
        {aside ? null : database ? <PublicAccess database={database} /> : <Networking />}
        {database ? (
          <ResourceBackupsCard resource={resource} canRead={perms.can("backup:read")} />
        ) : null}
      </div>
    </div>
  )
}

function ActiveDeploy({ deployment, now }: { deployment: Deployment; now: number }) {
  const { resource } = useResource()
  const rollout = rolloutOf(deployment)
  const links = useResourceLinks()
  const status = deploymentStatus(deployment)
  return (
    <Section
      id="active-deploy"
      title={`Deploy #${deployment.number}`}
      description={<Status tone={status.tone} label={status.label} detail={`${formatDuration(deploymentDuration(deployment, now))} elapsed`} />}
      actions={
        <Link href={links.deployment(resource.id, deployment.id)} className="link">
          View log
        </Link>
      }
    >
      <DeployStages label={`Deploy #${deployment.number} stages`} stages={deployStages(deployment.stages, now)} />
      {rollout?.phase ? (
        <div className={styles.after}>
          <RolloutProgress report={rollout} outcome="live" compact />
        </div>
      ) : null}
      {deployment.state === "queued" ? (
        <p className={`${styles.note} ${styles.after}`}>{deployment.stages[0]?.message || "Waiting for the server’s agent to pick it up."}</p>
      ) : null}
    </Section>
  )
}

function CurrentRelease({ deployment, now }: { deployment: Deployment | undefined; now: number }) {
  const { resource } = useResource()
  const links = useResourceLinks()
  const actor = useActorName(resource.org_id)
  if (!deployment) {
    return (
      <Section id="current-deploy" title="Current release">
        <p className={styles.muted}>Not deployed yet.</p>
      </Section>
    )
  }
  const commit = shortCommit(deployment.commit)
  const strategy = strategyShort(rolloutOf(deployment) ?? {})
  const items: DetailItem[] = [
    {
      term: "Deploy",
      value: (
        <span className={styles.inline}>
          <Link href={links.deployment(resource.id, deployment.id)} className="link">
            #{deployment.number}
          </Link>
          <span className={styles.muted}>
            {deployPast(deployment)} by {actor(deployment)} · {formatRelative(deployment.finished_at ?? deployment.created_at, now)}
          </span>
        </span>
      ),
    },
    ...(commit ? [{ term: "Commit", value: <Ref>{commit}</Ref> }] : []),
    {
      term: "Image",
      value: deployment.image_digest ? (
        <Copyable value={deployment.image_digest} label="image digest" display={shortDigest(deployment.image_digest) ?? undefined} />
      ) : (
        <span className="mono">{deployment.image ?? "—"}</span>
      ),
    },
    { term: "Took", value: formatDuration(deploymentDuration(deployment, now)) },
    ...(strategy ? [{ term: "Rollout", value: strategy }] : []),
  ]
  return (
    <Section
      id="current-deploy"
      title="Current release"
      actions={
        <Link href={links.tab(resource.id, "deployments")} className="link muted">
          All deployments
        </Link>
      }
    >
      <DetailList items={items} />
      <div className={styles.after}>
        <DeployStages label={`Deploy #${deployment.number} stages, each as wide as it took`} layout="proportional" stages={deployStages(deployment.stages, now)} />
      </div>
    </Section>
  )
}

function Replicas({ containers, error, loading, reportedAt }: { containers?: ContainerView[]; error?: unknown; loading: boolean; reportedAt?: string | null }) {
  const { resource, perms, reload } = useResource()
  const [removing, setRemoving] = useState<ContainerView | null>(null)
  const canOperate = perms.can("resource:operate")
  // A stopped resource is started as a whole (the API refuses starting one of its containers).
  const stopped = resource.desired_state === "stopped"

  const act = async (container: ContainerView, action: "start" | "stop" | "restart") => {
    try {
      await api.post(`/resources/${resource.id}/containers/${encodeURIComponent(container.name)}/actions`, { action })
      notify.success(`${action === "restart" ? "Restarted" : action === "stop" ? "Stopped" : "Started"} ${container.name}`)
      await Promise.all([reload(), invalidate(`/resources/${resource.id}/containers`)])
    } catch (caught) {
      notify.error(`Couldn’t ${action} ${container.name}`, { description: errorMessage(caught) })
    }
  }

  const columns: Column<ContainerView>[] = [
    { key: "name", header: "Name", cell: (row) => row.name, mono: true, sortValue: (row) => row.name },
    { key: "state", header: "State", cell: (row) => <Status tone={containerTone(row)} label={containerLabel(row)} /> },
    { key: "restarts", header: "Restarts", cell: (row) => row.restart_count, align: "end", hideOnNarrow: true },
    { key: "cpu", header: "CPU", cell: (row) => `${row.cpu_percent.toFixed(1)}%`, align: "end", hideOnNarrow: true },
    {
      key: "memory",
      header: "Memory",
      cell: (row) => (
        <span className={styles.nowrap}>
          {formatBytes(row.memory_bytes)}
          {row.memory_limit_bytes > 0 ? <span className="hide-narrow"> / {formatBytes(row.memory_limit_bytes)}</span> : null}
        </span>
      ),
      align: "end",
    },
    { key: "started", header: "Started", cell: (row) => formatRelative(row.started_at), muted: true, align: "end", hideOnNarrow: true },
    ...(canOperate
      ? [
          {
            key: "actions",
            header: "",
            align: "end" as const,
            width: "3rem",
            cell: (row: ContainerView) => (
              <ActionMenu
                label={`Actions for ${row.name}`}
                items={[
                  { id: "restart", label: stopped ? "Restart (start the resource first)" : "Restart", disabled: stopped, onSelect: () => void act(row, "restart") },
                  row.state === "running"
                    ? { id: "stop", label: "Stop", onSelect: () => void act(row, "stop") }
                    : { id: "start", label: stopped ? "Start (start the resource first)" : "Start", disabled: stopped, onSelect: () => void act(row, "start") },
                  { id: "remove", label: "Remove…", danger: true, separated: true, onSelect: () => setRemoving(row) },
                ]}
              />
            ),
          },
        ]
      : []),
  ]

  const ready = containers?.filter((item) => item.state === "running" && item.health !== "unhealthy").length ?? 0
  return (
    <Section
      id="replicas"
      title="Replicas"
      description={containers ? `${ready} of ${containers.length} ready${reportedAt ? ` · reported ${formatRelative(reportedAt).toLowerCase()}` : ""}` : undefined}
    >
      {error && !containers ? (
        <Notice tone="warning" title="Couldn’t ask the server for its containers">
          {errorMessage(error)}
        </Notice>
      ) : loading ? (
        <SkeletonLines lines={Math.max(1, resource.status?.desired ?? 1)} label="Loading replicas…" />
      ) : (
        <DataTable
          label="Replicas"
          dense
          columns={columns}
          rows={containers ?? []}
          rowKey={(row) => row.id || row.name}
          empty={resource.current_deployment_id ? "No containers reported yet." : "No containers until the first deploy."}
        />
      )}
      {removing ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : setRemoving(null))}
          resourceName={removing.name}
          resourceKind="container"
          actionLabel="Remove container"
          description="The container is deleted. Kubeify starts a replacement on the next deploy or restart."
          consequences={[`${removing.name} stops and is removed from the server.`, "Its writable layer is lost; volumes are kept."]}
          onConfirm={async () => {
            await api.post(`/resources/${resource.id}/containers/${encodeURIComponent(removing.name)}/actions`, { action: "remove", confirm: removing.name })
            notify.success(`Removed ${removing.name}`)
            setRemoving(null)
            await invalidate(`/resources/${resource.id}/containers`)
          }}
        />
      ) : null}
    </Section>
  )
}

function Usage({ containers, loading }: { containers?: ContainerView[]; loading: boolean }) {
  const { resource } = useResource()
  const running = containers?.filter((item) => item.state === "running") ?? []
  if (loading && !containers) {
    return (
      <Section id="usage" title="Usage">
        <SkeletonLines lines={2} label="Loading usage…" />
      </Section>
    )
  }
  if (running.length === 0) {
    return (
      <Section id="usage" title="Usage">
        <p className={styles.muted}>Shown once replicas are running.</p>
      </Section>
    )
  }
  const cpu = running.reduce((sum, item) => sum + item.cpu_percent, 0)
  const memory = running.reduce((sum, item) => sum + item.memory_bytes, 0)
  const memoryLimit = running.reduce((sum, item) => sum + item.memory_limit_bytes, 0)
  const cpuLimit = resource.spec.limits?.cpu_millicores
  const cores = cpuLimit ? (cpuLimit / 1000) * running.length : null
  const gb = (bytes: number) => Math.round((bytes / 1024 ** 3) * 100) / 100
  return (
    <Section id="usage" title="Usage" description="now">
      <div className={styles.usage}>
        {cores ? (
          <UsageMeter label="CPU" value={Math.round(cpu)} max={Math.round(cores * 100)} capacity={`${cores} ${cores === 1 ? "core" : "cores"}`} />
        ) : (
          <DetailList items={[{ term: "CPU", value: `${cpu.toFixed(1)}% of one core · no limit` }]} />
        )}
        {memoryLimit > 0 ? <UsageMeter label="Memory" value={gb(memory)} max={gb(memoryLimit)} unit="GB" /> : null}
      </div>
    </Section>
  )
}

function Networking() {
  const { resource, environment, servers } = useResource()
  const ports = resource.spec.ports ?? []
  const probe = resource.spec.health_check?.probe
  const server = serverName(servers, resource.server_id)
  // Apps and services are private until they get a domain (decision n56), unless a published port or the host's
  // network makes them reachable at the server's address: say which, instead of leaving it blank.
  const placed = routed(resource) && Boolean(resource.server_id)
  const fallback = needsDomainsForExposure(resource)
  const domains = useApi<DomainList>(placed && fallback ? domainsKey(resource.id) : null)
  const reach = exposure(resource, domains.data)
  const where = environment?.name ?? "this environment"
  const items: DetailItem[] = [
    ...(routed(resource) && (!placed || !fallback || domains.data)
      ? [
          {
            term: "Public",
            value:
              reach.kind === "public-domain" && isWildcard(reach.domain) ? (
                <span className="mono" translate="no">
                  {reach.domain.hostname}
                </span>
              ) : reach.kind === "public-domain" ? (
                <a className="link mono" href={reach.domain.url} target="_blank" rel="noreferrer" translate="no">
                  {reach.domain.hostname}
                  {reach.domain.path_prefix === "/" ? "" : reach.domain.path_prefix}
                  <span className="visually-hidden"> (opens in a new tab)</span>
                </a>
              ) : reach.kind === "private" ? (
                <span>
                  Private <span className={styles.muted}>· only resources in {where} reach it</span>
                </span>
              ) : (
                <span>
                  {exposureLabel(reach)} <span className={styles.muted}>· at {server ? `${server}’s` : "the server’s"} address, without a domain</span>
                </span>
              ),
          },
        ]
      : []),
    ...ports.map((port) => ({
      term: `Internal ${port.container_port}`,
      value: <Copyable value={`${resource.slug}:${port.container_port}`} label={`internal address for port ${port.container_port}`} />,
    })),
    ...resource.ports.map((port) => ({
      term: `Published ${port.host_port}`,
      value: (
        <span className={styles.inline}>
          <span className="mono">
            {port.host_port}/{port.protocol}
          </span>
          <span className={styles.muted}>
            → {port.container_port}
            {server ? ` on ${server}` : ""}
          </span>
        </span>
      ),
    })),
    {
      term: "Health",
      value: probe ? (
        <span>
          <span className="mono">
            {probe.type === "http" ? `GET ${probe.path ?? "/"} :${probe.port}` : probe.type === "tcp" ? `TCP :${probe.port}` : probe.command.join(" ")}
          </span>{" "}
          <span className={styles.muted}>every {resource.spec.health_check?.interval_seconds ?? 5} s</span>
        </span>
      ) : (
        <span className={styles.muted}>No health check</span>
      ),
    },
  ]
  return (
    <Section id="networking" title="Networking">
      <DetailList items={items} termWidth="8.5rem" />
      <p className={`${styles.note} ${styles.after}`}>Other resources in this environment reach it by name. Publish it from the Domains tab.</p>
    </Section>
  )
}

function Connection({ database }: { database: DatabaseView }) {
  const { perms } = useResource()
  const connection = database.connection
  const canReveal = perms.can("env:read_secret")
  const reveal = async (field: "password" | "url" | "public_url") => {
    const revealed = await api.post<DatabaseView>(`/databases/${database.id}/connection/reveal`, {})
    return String(revealed.connection[field] ?? "")
  }
  const denied = "Needs permission to read secrets."
  const items: DetailItem[] = [
    { term: "Host", value: <Copyable value={connection.host} label="host" /> },
    { term: "Port", value: <span className="mono">{connection.port}</span> },
    ...(connection.user ? [{ term: "User", value: <Copyable value={connection.user} label="user" /> }] : []),
    ...(connection.database ? [{ term: "Database", value: <Copyable value={connection.database} label="database name" /> }] : []),
    { term: "Password", value: <SecretValue label="password" onReveal={() => reveal("password")} canReveal={canReveal} deniedReason={denied} /> },
    { term: "URL", value: <SecretValue label="connection URL" onReveal={() => reveal("url")} canReveal={canReveal} deniedReason={denied} /> },
    { term: "Reference", value: <Copyable value={connection.reference} label="variable reference" /> },
  ]
  return (
    <Section id="connection" title="Connection" description={canReveal ? "Revealing is recorded in the audit log" : undefined}>
      <DetailList items={items} termWidth="7rem" />
      <p className={`${styles.note} ${styles.after}`}>
        Paste the reference as a variable’s value in another resource of this environment; it resolves to the connection URL at deploy.
      </p>
    </Section>
  )
}

function PublicAccess({ database }: { database: DatabaseView }) {
  const { perms, reload } = useResource()
  const [confirming, setConfirming] = useState(false)
  const [typed, setTyped] = useState("")
  const [pending, setPending] = useState(false)
  const allowed = perms.can("resource:update") && perms.can("deploy:create")
  const connection = database.connection

  const apply = async (next: boolean) => {
    setPending(true)
    try {
      const result = await api.put<ExposureResult>(`/databases/${database.id}/exposure`, next ? { public: true, confirm: database.slug } : { public: false })
      // Protected environment: the change waits for approval as a deployment request.
      const awaiting = !result.deployment_id && Boolean(result.deployment_request_id)
      notify.success(awaiting ? "Waiting for approval" : next ? "Publishing the database" : "The database is private again", {
        description: awaiting ? "The deploy that applies it starts once the request is approved." : (result.warning ?? "A short deploy applies it."),
      })
      await Promise.all([reload(), invalidate(`/resources/${database.id}/deployments`)])
    } finally {
      setPending(false)
    }
  }

  const canRenew = perms.can("resource:operate")
  const [renewing, setRenewing] = useState(false)
  const renew = async () => {
    setRenewing(true)
    try {
      await api.post(`/databases/${database.id}/tls/renew`, {})
      notify.success("Renewing the certificate", { description: "The database loads it without a restart where its engine can; otherwise a short redeploy applies it." })
      await reload()
    } catch (caught: unknown) {
      notify.error("Couldn’t renew the certificate", { description: errorMessage(caught) })
    } finally {
      setRenewing(false)
    }
  }

  // Redis and Valkey get a TLS-only public listener; the other engines share one port with the environment and can't refuse plain connections there.
  const tlsOnly = database.engine === "redis" || database.engine === "valkey"
  const tls = connection.tls
  const items = ((): DetailItem[] => {
    if (!database.public || !connection.public_host) return []
    const out: DetailItem[] = [{ term: "Address", value: <Copyable value={`${connection.public_host}:${connection.public_port ?? ""}`} label="public address" /> }]
    if (tls) {
      out.push({ term: "TLS", value: tls.required ? "Required" : "Offered, not required" })
      out.push({
        term: "Issuer",
        value: tls.issuer === "public" ? `Let’s Encrypt for ${tls.domain ?? "its domain"}; clients verify it with their system’s roots` : "Kubeify’s CA",
      })
      if (tls.domain && tls.public_pending) out.push({ term: "Domain", value: `${tls.domain}: ${tls.public_pending}. Kubeify’s certificate serves meanwhile.` })
      if (tls.issuer !== "public" && tls.ca_certificate) {
        out.push({
          term: "CA certificate",
          value: (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                const url = URL.createObjectURL(new Blob([tls.ca_certificate], { type: "application/x-pem-file" }))
                const link = document.createElement("a")
                link.href = url
                link.download = "kubeify-ca.crt"
                link.click()
                URL.revokeObjectURL(url)
              }}
            >
              Download kubeify-ca.crt
            </Button>
          ),
        })
      }
      if (tls.expires_at) {
        out.push({
          term: "Certificate",
          value: (
            <span>
              Expires {new Date(tls.expires_at).toLocaleDateString()}; renewed automatically 30 days ahead
              {tls.last_delivery === "reload" ? ", loaded without a restart" : tls.last_delivery === "approval" ? ", the redeploy waits for approval" : ""}.{" "}
              {canRenew ? (
                <Button size="sm" variant="ghost" disabled={renewing} onClick={() => void renew()}>
                  Renew now
                </Button>
              ) : null}
            </span>
          ),
        })
      }
      if (tls.last_error) out.push({ term: "Last renewal", value: `Failed: ${tls.last_error}. Kubeify retries automatically.` })
    }
    return out
  })()

  return (
    <Section id="public-access" title="Public access">
      <SwitchField
        label="Reachable from the internet"
        description={
          database.public
            ? tlsOnly
              ? "Anyone who has the password can connect. Public connections must use TLS."
              : "Anyone who has the password can connect. TLS is offered, but unencrypted connections are accepted too: use the public URL, which requires TLS and verifies the certificate."
            : "Off: only resources in this environment can connect."
        }
        checked={database.public}
        disabled={!allowed || pending}
        onCheckedChange={(checked: boolean) => {
          if (checked) {
            setTyped("")
            setConfirming(true)
          } else {
            void apply(false).catch((caught: unknown) => notify.error("Couldn’t make it private", { description: errorMessage(caught) }))
          }
        }}
      />
      {!allowed ? <p className={styles.note}>Needs permission to change and deploy this resource.</p> : null}
      {items.length ? <DetailList items={items} termWidth="7rem" /> : null}
      <TaskDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={`Publish ${database.name} on the internet?`}
        description="The database port opens on the server’s public address. Bots scan for open database ports within minutes; only a strong password stands between them and your data."
        submitLabel="Publish database"
        submitDisabled={typed.trim() !== database.slug}
        onSubmit={() => apply(true)}
      >
        <Notice tone="danger" title="Keep it off unless something outside this environment must connect." />
        <p className={styles.note}>
          {tlsOnly
            ? "The public port accepts only TLS connections, with a certificate from Kubeify’s CA (or Let’s Encrypt once you link a domain), renewed automatically."
            : "The database offers TLS with a certificate from Kubeify’s CA, but can’t refuse unencrypted connections on its public port. Clients must require TLS themselves (the public URL does)."}
        </p>
        <FormField label="Type the database name to confirm" description={<>Enter <span className="mono">{database.slug}</span> exactly.</>}>
          <TextInput mono value={typed} onValueChange={(value: string) => setTyped(value)} spellCheck={false} autoCapitalize="off" name="confirm-database" />
        </FormField>
      </TaskDialog>
    </Section>
  )
}
