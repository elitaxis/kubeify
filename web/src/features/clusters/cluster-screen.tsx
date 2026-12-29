import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useEffect, useMemo, useRef, useState } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { ConfirmDialog, DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { Tag } from "@/components/ui/tag"
import { Segmented } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { isNotFound, LoadError } from "@/features/shared/load-error"
import { useServerAccess } from "@/features/servers/access"
import { DedicationSection } from "@/features/servers/dedication"
import { UpdatedAgo } from "@/features/servers/parts"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type {
  ClusterDetail,
  ClusterEvent,
  ClusterNode,
  ClusterOperation,
  DrainPlan,
  K3sVersions,
  NodeRole,
  Server,
  UpgradePlan,
} from "@/lib/api/types"
import { apiKey, invalidate, useApi, usePolling } from "@/lib/data"
import { formatRelative, formatTimestamp, plural } from "@/lib/format"
import { linkTo } from "@/lib/links"
import { CLUSTERS_KEY, clusterKey, clusterStatus, kindLabel, memory, nodeLabel, nodeTone, operationName, operationTone, POLL_MS, stepsOf, version, eventText } from "./model"
import styles from "./clusters.module.css"

const MANAGE_REASON = "Only Kubeify admins can change clusters."

export interface ClusterActions {
  cordon: (node: ClusterNode, on: boolean) => Promise<void>
  drainPlan: (node: ClusterNode) => Promise<DrainPlan>
  drain: (node: ClusterNode, force: boolean) => Promise<void>
  remove: (node: ClusterNode) => Promise<void>
  addNodes: (nodes: { server_id: string; role: NodeRole }[]) => Promise<void>
  upgradePlan: (version: string) => Promise<UpgradePlan>
  upgrade: (version: string) => Promise<void>
  cancel: (op: ClusterOperation) => Promise<void>
  reinstall: () => Promise<void>
  deleteCluster: () => Promise<void>
}

// The live page: loads, polls and wires the actions to the API.
const BUSY = "Wait until the current change to this cluster is done."

export function ClusterScreen({ clusterId }: { clusterId: string }) {
  const navigate = useNavigate()
  const { canManage } = useServerAccess()
  const key = clusterKey(clusterId)
  const detail = useApi<ClusterDetail>(key)
  usePolling(key, POLL_MS)
  const opsKey = `${key}/operations`
  const ops = useApi<ClusterOperation[]>(opsKey)
  usePolling(opsKey, POLL_MS)
  const eventsKey = apiKey(`${key}/events`, { limit: 30 })
  const events = useApi<ClusterEvent[]>(eventsKey)
  usePolling(eventsKey, POLL_MS * 2)
  const servers = useApi<Server[]>(canManage ? "/servers" : null)
  const refresh = () => invalidate((k) => k.startsWith(key) || k === CLUSTERS_KEY)
  const node = (n: ClusterNode) => `${key}/nodes/${encodeURIComponent(n.name)}`

  const actions: ClusterActions = {
    cordon: async (n, on) => {
      await api.post(`${node(n)}/${on ? "cordon" : "uncordon"}`, {})
      announce(on ? `New apps are paused on ${n.name}` : `New apps can start on ${n.name} again`)
      await refresh()
    },
    drainPlan: (n) => api.get<DrainPlan>(`${node(n)}/drain-plan`),
    drain: async (n, force) => {
      await api.post(`${node(n)}/drain`, { force })
      await refresh()
    },
    remove: async (n) => {
      await api.delete(node(n), { confirm: n.name })
      await refresh()
    },
    addNodes: async (nodes) => {
      await api.post(`${key}/nodes`, { nodes })
      await refresh()
    },
    upgradePlan: (v) => api.get<UpgradePlan>(`${key}/upgrade-plan`, { query: { version: v } }),
    upgrade: async (v) => {
      await api.post(`${key}/upgrade`, { version: v })
      await refresh()
    },
    cancel: async (op) => {
      await api.post(`${key}/operations/${op.id}/cancel`, {})
      await refresh()
    },
    reinstall: async () => {
      await api.post(`${key}/addons`, {})
      await refresh()
    },
    deleteCluster: async () => {
      const name = detail.data?.cluster.name ?? ""
      await api.delete(key, { confirm: name })
      await invalidate(CLUSTERS_KEY)
      notify.success(detail.data?.cluster.kind === "k3s" ? `Removing ${name}` : `Forgot ${name}`)
      navigate({ to: "/servers" })
    },
  }

  if (detail.error && !detail.data) {
    return (
      <>
        <PageHeader title={isNotFound(detail.error) ? "Cluster not found" : "Cluster"} trail={[{ label: "Servers", link: linkTo({ to: "/servers" }) }]} />
        <LoadError error={detail.error} onRetry={() => detail.reload()} what="the cluster" notFound={{ what: "Cluster", link: linkTo({ to: "/servers" }), label: "Go to Servers" }} />
      </>
    )
  }
  if (!detail.data) {
    return (
      <>
        <PageHeader title="Cluster" trail={[{ label: "Servers", link: linkTo({ to: "/servers" }) }]} />
        <SkeletonLines lines={6} label="Loading the cluster" />
      </>
    )
  }
  return (
    <ClusterView
      detail={detail.data}
      operations={ops.data ?? []}
      events={events.data ?? []}
      servers={servers.data ?? []}
      canManage={canManage}
      actions={actions}
      updatedAt={detail.updatedAt}
      failed={Boolean(detail.error)}
    />
  )
}

function NodeActions({ node, detail, actions, onDrain, onRemove }: { node: ClusterNode; detail: ClusterDetail; actions: ClusterActions; onDrain: () => void; onRemove: () => void }) {
  const busy = Boolean(detail.active_operation)
  const run = (work: () => Promise<void>) => () => {
    work().catch((caught: unknown) => notify.error("Couldn’t change the server", { description: errorMessage(caught) }))
  }
  return (
    <ActionMenu
      label={`Actions for ${node.name}`}
      items={[
        node.unschedulable
          ? { id: "uncordon", label: "Resume new apps", onSelect: run(() => actions.cordon(node, false)) }
          : { id: "cordon", label: "Pause new apps", onSelect: run(() => actions.cordon(node, true)) },
        { id: "drain", label: "Move apps off…", onSelect: onDrain, disabled: busy },
        { id: "remove", label: "Remove from cluster…", onSelect: onRemove, danger: true, separated: true, disabled: busy },
      ]}
    />
  )
}

// The page itself, from data (the gallery renders it with sample data).
export function ClusterView({
  detail,
  operations,
  events,
  servers,
  canManage,
  actions,
  updatedAt,
  failed,
}: {
  detail: ClusterDetail
  operations: readonly ClusterOperation[]
  events: readonly ClusterEvent[]
  servers: readonly Server[]
  canManage: boolean
  actions: ClusterActions
  updatedAt?: number
  failed?: boolean
}) {
  const { cluster } = detail
  const status = clusterStatus(cluster)
  const [draining, setDraining] = useState<ClusterNode | null>(null)
  const [removing, setRemoving] = useState<ClusterNode | null>(null)
  const [adding, setAdding] = useState(false)
  const [upgrading, setUpgrading] = useState(false)
  const manage = canManage && detail.manages_nodes
  const active = detail.active_operation
  const v = version(cluster)

  const columns = useMemo<readonly Column<ClusterNode>[]>(
    () => [
      {
        key: "name",
        header: "Server",
        cell: (n) => <StackedCell primary={n.name} secondary={n.role === "server" ? "Manager" : "Worker"} />,
        sortValue: (n) => `${n.role === "server" ? 0 : 1}${n.name}`,
      },
      {
        key: "status",
        header: "Status",
        cell: (n) => <Status tone={nodeTone(n)} label={nodeLabel(n)} detail={n.state === "failed" ? n.state_message || undefined : undefined} />,
      },
      { key: "version", header: "Version", cell: (n) => n.kubelet_version ?? "–", mono: true, hideOnNarrow: true },
      { key: "ip", header: "Address", cell: (n) => n.internal_ip ?? "–", mono: true, hideOnNarrow: true },
      {
        key: "capacity",
        header: "Capacity",
        cell: (n) => {
          const cpu = n.capacity.cpu
          const mem = memory(n.capacity)
          return cpu || mem ? [cpu ? `${cpu} CPU` : null, mem].filter(Boolean).join(", ") : "–"
        },
        muted: true,
        hideOnNarrow: true,
      },
      ...(manage
        ? [
            {
              key: "actions",
              header: "",
              align: "end" as const,
              cell: (n: ClusterNode) => <NodeActions node={n} detail={detail} actions={actions} onDrain={() => setDraining(n)} onRemove={() => setRemoving(n)} />,
            },
          ]
        : []),
    ],
    [manage, detail, actions],
  )

  const freeServers = servers.filter((s) => s.status === "online" && !detail.nodes.some((n) => n.server_id === s.id))

  return (
    <>
      <PageHeader
        title={cluster.name}
        trail={[{ label: "Servers", link: linkTo({ to: "/servers" }) }]}
        status={<Status tone={status.tone} label={status.label} detail={status.detail} />}
        meta={
          <>
            <span>{kindLabel(cluster)}</span>
            {v ? <span className="mono">{v}</span> : null}
            <span className="hide-narrow">{plural(cluster.environment_count, "environment")}</span>
            <UpdatedAgo at={updatedAt} failed={failed} />
          </>
        }
        actions={
          manage ? (
            <Button variant="primary" onClick={() => setAdding(true)} disabledReason={active ? BUSY : null}>
              Add servers
            </Button>
          ) : undefined
        }
      />
      {active ? <OperationNotice op={active} canManage={canManage} onCancel={() => actions.cancel(active)} /> : null}
      {!detail.manages_nodes ? (
        <p className={styles.lead}>Imported cluster: Kubeify deploys apps here and shows its servers, but whoever runs the cluster manages and upgrades them.</p>
      ) : null}

      <Section id="nodes" title="Servers">
        <DataTable label="Servers in this cluster" columns={columns} rows={detail.nodes} rowKey={(n) => n.name} defaultSort={{ key: "name", direction: "ascending" }} empty="No servers yet." />
      </Section>

      <DedicationSection
        key={cluster.dedicated_org_id ?? "shared"}
        kind="cluster"
        path={`/clusters/${cluster.id}`}
        orgId={cluster.dedicated_org_id}
        canManage={canManage}
        onSaved={() => invalidate((k) => k.startsWith(`/clusters/${cluster.id}`) || k === CLUSTERS_KEY)}
      />

      {detail.manages_nodes ? (
        <Section
          id="version"
          title="Version"
          layout="aside"
          description={canManage ? "Upgrades one server at a time, managers first. If one fails, the upgrade stops and that server is rolled back." : MANAGE_REASON}
        >
          <div className={styles.row}>
            <span className="mono">{cluster.k3s_version ?? "–"}</span>
            {canManage ? (
              <Button size="sm" onClick={() => setUpgrading(true)} disabledReason={active ? BUSY : null}>
                Upgrade…
              </Button>
            ) : null}
          </div>
        </Section>
      ) : null}

      <Section id="installs" title="Cluster components" layout="aside">
        <DetailList
          label="Cluster components"
          items={[
            {
              term: "Web router",
              value: cluster.ingress_namespace ? (
                <span>
                  The cluster’s own Traefik (namespace <span className="mono">{cluster.ingress_namespace}</span>, class <span className="mono">{cluster.ingress_class ?? "–"}</span>)
                </span>
              ) : (
                <Status
                  tone={cluster.addons_state === "installed" ? "success" : cluster.addons_state === "failed" ? "danger" : "pending"}
                  label={cluster.addons_state === "installed" ? "Kubeify’s web router is installed" : cluster.addons_state === "failed" ? "Installing Kubeify’s web router failed" : "Kubeify’s web router isn’t installed yet"}
                  detail={cluster.addons_message || undefined}
                />
              ),
            },
            {
              term: "Load balancer",
              value:
                cluster.load_balancer === "servicelb"
                  ? "ServiceLB (uses the servers’ own addresses)"
                  : cluster.load_balancer === "metallb"
                    ? `MetalLB: ${cluster.metallb_addresses.join(", ")}`
                    : "The cluster’s own",
            },
            { term: "Public address", value: cluster.ingress_address ? <span className="mono">{cluster.ingress_address}</span> : "None yet" },
            {
              term: "Replicated storage (Longhorn)",
              value: cluster.longhorn === "off" ? "Not installed" : cluster.longhorn === "installed" ? "Installed" : cluster.longhorn === "installing" ? "Installing" : "Install failed",
            },
            { term: "Default storage", value: cluster.default_storage_class ? <span className="mono">{cluster.default_storage_class}</span> : "The cluster’s default" },
            { term: "Cluster address", value: <span className="mono">{cluster.api_url || "–"}</span> },
            {
              term: "Kubeify’s access",
              value: (
                <Status
                  tone={cluster.credential_scope === "scoped" ? "success" : cluster.credential_scope === "full" ? "warning" : "pending"}
                  label={cluster.credential_scope === "scoped" ? "Limited to what Kubeify needs" : cluster.credential_scope === "full" ? "Full administrator access" : "Not checked yet"}
                  detail={
                    cluster.credential_scope === "full"
                      ? cluster.kind === "k3s"
                        ? "Set up before Kubeify limited its access. Set the cluster up again to narrow it."
                        : "The imported credentials can do anything in the cluster."
                      : undefined
                  }
                />
              ),
            },
            ...(cluster.kind === "k3s"
              ? [
                  {
                    term: "Access token",
                    value: cluster.credential_expires_at
                      ? `Short-lived, renewed automatically before ${new Date(cluster.credential_expires_at).toLocaleDateString()}`
                      : "Long-lived. It’s replaced by a short-lived one the next time the cluster’s settings are applied.",
                  },
                ]
              : []),
          ]}
        />
        {canManage ? (
          <div className={styles.row}>
            <Button size="sm" onClick={() => actions.reinstall().catch((caught: unknown) => notify.error("Couldn’t start", { description: errorMessage(caught) }))} disabledReason={active ? BUSY : null}>
              Reinstall components
            </Button>
          </div>
        ) : null}
      </Section>

      <Section id="activity" title="Activity">
        {operations.length === 0 && events.length === 0 ? (
          <p className={styles.hint}>Nothing has happened yet.</p>
        ) : (
          <ul className={styles.events}>
            {events.map((e) => (
              <li key={`${e.at}-${e.message}`} className={styles.event}>
                <Status tone={e.level === "error" ? "danger" : e.level === "warning" ? "warning" : "idle"} label={eventText(e.message)} />
                <time className={styles.time} dateTime={e.at} title={formatTimestamp(e.at)}>
                  {formatRelative(e.at)}
                </time>
              </li>
            ))}
          </ul>
        )}
      </Section>

      {canManage ? (
        <Section
          id="delete"
          title={cluster.kind === "k3s" ? "Remove the cluster" : "Forget the cluster"}
          layout="aside"
          description={
            cluster.environment_count > 0
              ? "Environments still deploy here. Move them to Docker or another cluster first."
              : cluster.kind === "k3s"
                ? "Uninstalls k3s from every server. Apps and storage in the cluster are deleted."
                : "Kubeify forgets the credentials; nothing in the cluster changes."
          }
        >
          <DestructiveConfirm
            resourceName={cluster.name}
            resourceKind="cluster"
            actionLabel={cluster.kind === "k3s" ? "Remove cluster" : "Forget cluster"}
            consequences={
              cluster.kind === "k3s"
                ? [`k3s is uninstalled from ${plural(detail.nodes.length, "server")}`, "Everything running in the cluster stops and its data is deleted"]
                : ["Kubeify deletes its copy of the kubeconfig", "The cluster itself keeps running"]
            }
            onConfirm={actions.deleteCluster}
            disabledReason={cluster.environment_count > 0 ? "Environments still deploy to this cluster." : active ? "Something is running on this cluster." : undefined}
          />
        </Section>
      ) : null}

      {draining ? <DrainDialog node={draining} actions={actions} onClose={() => setDraining(null)} /> : null}
      {removing ? (
        <DestructiveConfirm
          resourceName={removing.name}
          resourceKind="server"
          actionLabel="Remove server"
          trigger={false}
          open
          onOpenChange={(open) => {
            if (!open) setRemoving(null)
          }}
          consequences={["Apps on it move to other servers in the cluster, respecting each app’s limit on how many copies may be down at once", "It leaves the cluster and k3s is uninstalled from it"]}
          onConfirm={async () => {
            await actions.remove(removing)
            setRemoving(null)
          }}
        />
      ) : null}
      {adding ? <AddNodesDialog servers={freeServers} actions={actions} onClose={() => setAdding(false)} /> : null}
      {upgrading ? <UpgradeDialog current={cluster.k3s_version ?? undefined} actions={actions} onClose={() => setUpgrading(false)} /> : null}
    </>
  )
}

function OperationNotice({ op, canManage, onCancel }: { op: ClusterOperation; canManage: boolean; onCancel: () => Promise<void> }) {
  const steps = stepsOf(op)
  const last = steps[steps.length - 1]
  return (
    <Notice
      tone="progress"
      live
      title={`${operationName(op)}${op.state === "queued" ? " (waiting)" : ""}`}
      action={
        canManage ? (
          <Button size="sm" onClick={() => onCancel().catch((caught: unknown) => notify.error("Couldn’t cancel", { description: errorMessage(caught) }))}>
            Cancel
          </Button>
        ) : undefined
      }
    >
      <Status tone={operationTone(op)} label={last?.message ?? "Starting"} />
    </Notice>
  )
}

function DrainDialog({ node, actions, onClose }: { node: ClusterNode; actions: ClusterActions; onClose: () => void }) {
  const [plan, setPlan] = useState<DrainPlan | null>(null)
  const [error, setError] = useState<string | null>(null)
  const form = useAppForm({ defaultValues: { force: false }, onSubmit: ({ value }) => actions.drain(node, value.force) })
  const force = useSelector(form.store, (state) => state.values.force)
  // The page polls and rebuilds its actions; the plan is read once per node.
  const planOf = useRef(actions.drainPlan)
  useEffect(() => {
    let live = true
    planOf
      .current(node)
      .then((p) => {
        if (live) setPlan(p)
      })
      .catch((caught: unknown) => {
        if (live) setError(errorMessage(caught))
      })
    return () => {
      live = false
    }
  }, [node])
  const blocked = (plan?.blockers.length ?? 0) > 0 && !force
  return (
    <TaskDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      title={`Move apps off ${node.name}`}
      description="Stops new apps from starting on this server and moves its running copies elsewhere, respecting each app’s limit on how many may be down at once. New apps stay paused afterwards."
      submitLabel="Move apps off"
      submitDisabled={!plan || blocked}
      onSubmit={() => submitDialog(form)}
    >
      {error ? <Notice tone="danger" title="Couldn’t check what runs on this server">{error}</Notice> : null}
      {!plan && !error ? <SkeletonLines lines={3} label="Checking what runs on this server" /> : null}
      {plan ? (
        <>
          <p className={styles.hint}>
            {plan.evict.length} {plan.evict.length === 1 ? "copy (pod) moves" : "copies (pods) move"} elsewhere. {plan.skipped.length} stay: they run on every server, belong to this one, or have already finished.
          </p>
          {plan.blockers.length > 0 ? (
            <Notice tone="warning" title="These copies won’t start again elsewhere">
              <ul className={styles.plain}>
                {plan.blockers.map((b) => (
                  <li key={b.pod} className="mono">
                    {b.pod}
                  </li>
                ))}
              </ul>
            </Notice>
          ) : null}
          {plan.warnings.length > 0 ? (
            <ul className={styles.plain}>
              {plan.warnings.map((w) => (
                <li key={w.pod}>
                  <span className="mono">{w.pod}</span>: {w.reason}
                </li>
              ))}
            </ul>
          ) : null}
          {plan.blockers.length > 0 ? (
            <form.AppField name="force">{(field) => <field.Checkbox label="Delete these copies too. They are lost for good." />}</form.AppField>
          ) : null}
        </>
      ) : null}
    </TaskDialog>
  )
}

function AddNodesDialog({ servers, actions, onClose }: { servers: readonly Server[]; actions: ClusterActions; onClose: () => void }) {
  // They name a server of the list, not a field: all are said under it.
  const [errors, setErrors] = useState<Record<string, string>>({})
  const form = useAppForm({
    defaultValues: { nodes: {} as Record<string, NodeRole | undefined> },
    onSubmit: async () => {
      setErrors({})
      try {
        await actions.addNodes(chosen.map(([id, role]) => ({ server_id: id, role: role ?? "agent" })))
      } catch (caught) {
        setErrors(fieldErrors(caught))
        throw caught
      }
      onClose()
    },
  })
  const picks = useSelector(form.store, (state) => state.values.nodes)
  const chosen = Object.entries(picks).filter(([, role]) => role)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      title="Add servers"
      description="Each server joins over the private network. Going from one manager to three means adding two at once."
      submitLabel={chosen.length > 0 ? `Add ${plural(chosen.length, "server")}` : "Add servers"}
      submitDisabled={chosen.length === 0}
      onSubmit={() => submitDialog(form)}
    >
      {servers.length === 0 ? (
        <p className={styles.hint}>Every online server is already in this cluster. Add a server first.</p>
      ) : (
        <ul className={styles.picks}>
          {servers.map((s) => (
            <li key={s.id} className={styles.pick}>
              <span className={styles.pickName}>
                {s.name}
                {s.is_control_plane ? <Tag>Main Kubeify server</Tag> : null}
              </span>
              <Segmented
                aria-label={`Add ${s.name} as`}
                value={picks[s.id] ?? "none"}
                onValueChange={(value) => form.setFieldValue("nodes", { ...picks, [s.id]: value === "none" ? undefined : value === "server" ? "server" : "agent" })}
                options={[
                  { value: "none", label: "Skip" },
                  { value: "agent", label: "Worker" },
                  { value: "server", label: "Manager" },
                ]}
              />
            </li>
          ))}
        </ul>
      )}
      {Object.values(errors).map((e) => (
        <p key={e} className={styles.error} role="alert">
          {e}
        </p>
      ))}
    </TaskDialog>
  )
}

function UpgradeDialog({ current, actions, onClose }: { current?: string; actions: ClusterActions; onClose: () => void }) {
  const versions = useApi<K3sVersions>("/k3s-versions")
  const form = useAppForm({ defaultValues: { version: "" } })
  const [plan, setPlan] = useState<UpgradePlan | null>(null)
  const [problem, setProblem] = useState<string | null>(null)
  const [confirming, setConfirming] = useState(false)
  // A version can be selected again while its first request is still in flight.
  const latestRequest = useRef(0)
  const choose = (value: string) => {
    const request = ++latestRequest.current
    setPlan(null)
    setProblem(null)
    if (value) {
      actions
        .upgradePlan(value)
        .then((result) => {
          if (request === latestRequest.current) setPlan(result)
        })
        .catch((caught: unknown) => {
          if (request === latestRequest.current) setProblem(errorMessage(caught))
        })
    }
  }
  const options = (versions.data?.versions ?? []).filter((v) => v !== current).map((v) => ({ value: v, label: v }))
  return (
    <>
      <TaskDialog
        open={!confirming}
        onOpenChange={(open) => {
          if (!open) onClose()
        }}
        title="Upgrade k3s"
        description={current ? `Now ${current}. Upgrade one minor version at a time; every server must be ready.` : undefined}
        submitLabel="Review upgrade"
        submitDisabled={!plan}
        onSubmit={() => {
          setConfirming(true)
          return false
        }}
      >
        <form.AppField name="version" listeners={{ onChange: ({ value }) => choose(value) }}>
          {(field) => <field.Select label="Version" name="version" options={options} placeholder="Choose a version" />}
        </form.AppField>
        {problem ? <Notice tone="warning" title="This upgrade isn’t possible now">{problem}</Notice> : null}
        {plan ? (
          <ol className={styles.plan} aria-label="Upgrade order">
            {plan.steps.map((s) => (
              <li key={s.node}>
                <span className={styles.pickName}>{s.node}</span> <span className={styles.hint}>{s.role === "server" ? "manager" : "worker"}</span>{" "}
                <span className="mono">
                  {s.from ?? "?"} → {s.to}
                </span>
              </li>
            ))}
          </ol>
        ) : null}
      </TaskDialog>
      {plan ? (
        <ConfirmDialog
          open={confirming}
          onOpenChange={(open) => {
            if (!open) onClose()
          }}
          title={`Upgrade to ${plan.version}?`}
          description={`${plural(plan.steps.length, "server")} are upgraded one at a time. Apps move to other servers while theirs is upgraded.`}
          confirmLabel="Start upgrade"
          onConfirm={async () => {
            await actions.upgrade(plan.version)
            onClose()
          }}
        />
      ) : null}
    </>
  )
}
