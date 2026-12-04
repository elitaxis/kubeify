"use client"

import type { Route } from "next"
import { useRouter } from "next/navigation"
import { useEffect, useMemo, useRef, useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { ConfirmDialog, DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { Tag } from "@/components/ui/environment-band"
import { CheckboxField, FormField, Segmented, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { useServerAccess } from "@/features/servers/access"
import { DedicationSection } from "@/features/servers/dedication"
import { UpdatedAgo } from "@/features/servers/parts"
import { api, ApiError } from "@/lib/api"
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
import { plural } from "@/lib/format"
import { CLUSTERS_KEY, clusterKey, clusterStatus, kindLabel, memory, nodeLabel, nodeTone, operationName, operationTone, POLL_MS, stepsOf, version } from "./model"
import styles from "./clusters.module.css"

const MANAGE_REASON = "Only instance admins can change clusters."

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
export function ClusterScreen({ clusterId }: { clusterId: string }) {
  const router = useRouter()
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
      notify.success(on ? `${n.name} cordoned` : `${n.name} uncordoned`)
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
      router.push("/servers" as Route)
    },
  }

  if (detail.error && !detail.data) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title="Cluster" trail={[{ label: "Servers", href: "/servers" as Route }]} />
        {missing ? (
          <Notice tone="idle" title="This cluster doesn’t exist">
            It may have been deleted.
          </Notice>
        ) : (
          <LoadError error={detail.error} onRetry={() => detail.reload()} what="the cluster" />
        )}
      </>
    )
  }
  if (!detail.data) {
    return (
      <>
        <PageHeader title="Cluster" trail={[{ label: "Servers", href: "/servers" as Route }]} />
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
    work().catch((caught: unknown) => notify.error("Couldn’t change the node", { description: errorMessage(caught) }))
  }
  return (
    <ActionMenu
      label={`Actions for ${node.name}`}
      items={[
        node.unschedulable
          ? { id: "uncordon", label: "Uncordon", onSelect: run(() => actions.cordon(node, false)) }
          : { id: "cordon", label: "Cordon", onSelect: run(() => actions.cordon(node, true)) },
        { id: "drain", label: "Drain…", onSelect: onDrain, disabled: busy },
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
        header: "Node",
        cell: (n) => <StackedCell primary={n.name} secondary={n.role === "server" ? "Control plane" : "Worker"} />,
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
        trail={[{ label: "Servers", href: "/servers" as Route }]}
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
            <Button variant="primary" onClick={() => setAdding(true)} disabled={Boolean(active)}>
              Add nodes
            </Button>
          ) : undefined
        }
      />
      {active ? <OperationNotice op={active} canManage={canManage} onCancel={() => actions.cancel(active)} /> : null}
      {!detail.manages_nodes ? (
        <p className={styles.lead}>Imported: Kubeify deploys here and reads its nodes; whoever runs the cluster manages and upgrades them.</p>
      ) : null}

      <Section id="nodes" title="Nodes" description={String(detail.nodes.length)}>
        <DataTable label="Nodes" columns={columns} rows={detail.nodes} rowKey={(n) => n.name} defaultSort={{ key: "name", direction: "ascending" }} empty="No nodes yet." />
      </Section>

      <DedicationSection
        key={cluster.dedicated_org_id ?? "shared"}
        kind="cluster"
        name={cluster.name}
        path={`/clusters/${cluster.id}`}
        orgId={cluster.dedicated_org_id}
        canManage={canManage}
        onSaved={() => invalidate((k) => k.startsWith(`/clusters/${cluster.id}`) || k === CLUSTERS_KEY)}
      />

      {detail.manages_nodes ? (
        <Section
          id="version"
          title="k3s version"
          layout="aside"
          description={canManage ? "Upgrades go one node at a time, control plane first: drain, upgrade, wait until Ready, uncordon. A failure stops it and rolls that node back." : MANAGE_REASON}
        >
          <div className={styles.row}>
            <span className="mono">{cluster.k3s_version ?? "–"}</span>
            {canManage ? (
              <Button size="sm" onClick={() => setUpgrading(true)} disabled={Boolean(active)}>
                Upgrade…
              </Button>
            ) : null}
          </div>
        </Section>
      ) : null}

      <Section id="installs" title="Cluster components" layout="aside" description="What Kubeify installs and runs in the cluster.">
        <DetailList
          label="Cluster components"
          items={[
            {
              term: "Ingress",
              value: cluster.ingress_namespace ? (
                <span>
                  The cluster’s own Traefik: namespace <span className="mono">{cluster.ingress_namespace}</span>, class <span className="mono">{cluster.ingress_class ?? "–"}</span>
                </span>
              ) : (
                <Status
                  tone={cluster.addons_state === "installed" ? "success" : cluster.addons_state === "failed" ? "danger" : "pending"}
                  label={cluster.addons_state === "installed" ? "Traefik, installed" : cluster.addons_state === "failed" ? "Traefik, install failed" : "Traefik, not installed yet"}
                  detail={cluster.addons_message || undefined}
                />
              ),
            },
            {
              term: "Load balancer",
              value:
                cluster.load_balancer === "servicelb"
                  ? "ServiceLB (node addresses)"
                  : cluster.load_balancer === "metallb"
                    ? `MetalLB: ${cluster.metallb_addresses.join(", ")}`
                    : "The cluster’s own",
            },
            { term: "Ingress address", value: cluster.ingress_address ? <span className="mono">{cluster.ingress_address}</span> : "None yet" },
            {
              term: "Longhorn",
              value: cluster.longhorn === "off" ? "Not installed" : cluster.longhorn === "installed" ? "Installed" : cluster.longhorn === "installing" ? "Installing" : "Install failed",
            },
            { term: "Default storage", value: cluster.default_storage_class ? <span className="mono">{cluster.default_storage_class}</span> : "The cluster’s default class" },
            { term: "API server", value: <span className="mono">{cluster.api_url || "–"}</span> },
            {
              term: "Kubeify’s access",
              value: (
                <Status
                  tone={cluster.credential_scope === "scoped" ? "success" : cluster.credential_scope === "full" ? "warning" : "pending"}
                  label={cluster.credential_scope === "scoped" ? "Scoped role" : cluster.credential_scope === "full" ? "cluster-admin" : "Not checked yet"}
                  detail={
                    cluster.credential_scope === "full"
                      ? cluster.kind === "k3s"
                        ? "Provisioned before Kubeify’s scoped role; provision the cluster again to narrow it."
                        : "The imported kubeconfig can do anything in the cluster."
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
                      ? `Short-lived, renewed before ${new Date(cluster.credential_expires_at).toLocaleDateString()}`
                      : "Long-lived; replaced by a short-lived token on the next reconfigure",
                  },
                ]
              : []),
          ]}
        />
        {canManage ? (
          <div className={styles.row}>
            <Button size="sm" onClick={() => actions.reinstall().catch((caught: unknown) => notify.error("Couldn’t start", { description: errorMessage(caught) }))} disabled={Boolean(active)}>
              Reinstall components
            </Button>
          </div>
        ) : null}
      </Section>

      <Section id="activity" title="Activity" description={operations.length > 0 ? String(operations.length) : undefined}>
        {operations.length === 0 && events.length === 0 ? (
          <p className={styles.hint}>Nothing yet.</p>
        ) : (
          <ul className={styles.events}>
            {events.map((e) => (
              <li key={`${e.at}-${e.message}`} className={styles.event}>
                <Status tone={e.level === "error" ? "danger" : e.level === "warning" ? "warning" : "idle"} label={e.message} />
                <time className={styles.time} dateTime={e.at}>
                  {new Date(e.at).toLocaleString()}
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
              ? "Environments deploy here: move them to Docker mode or another cluster first."
              : cluster.kind === "k3s"
                ? "Uninstalls k3s from every node. Workloads and volumes in the cluster are deleted."
                : "Kubeify forgets the credentials; nothing in the cluster changes."
          }
        >
          <DestructiveConfirm
            resourceName={cluster.name}
            resourceKind="cluster"
            actionLabel={cluster.kind === "k3s" ? "Remove cluster" : "Forget cluster"}
            consequences={
              cluster.kind === "k3s"
                ? [`k3s is uninstalled from ${plural(detail.nodes.length, "node")}`, "Everything running in the cluster stops and its data is deleted"]
                : ["Kubeify deletes its copy of the kubeconfig", "The cluster itself keeps running"]
            }
            onConfirm={actions.deleteCluster}
            disabledReason={cluster.environment_count > 0 ? "Environments deploy to this cluster." : active ? "An operation is running." : undefined}
          />
        </Section>
      ) : null}

      {draining ? <DrainDialog node={draining} actions={actions} onClose={() => setDraining(null)} /> : null}
      {removing ? (
        <DestructiveConfirm
          resourceName={removing.name}
          resourceKind="node"
          actionLabel="Remove node"
          trigger={false}
          open
          onOpenChange={(open) => {
            if (!open) setRemoving(null)
          }}
          consequences={["Its pods are evicted (PodDisruptionBudgets hold)", "The node leaves the cluster and k3s is uninstalled from its server"]}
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
      title={`${operationName(op)}${op.state === "queued" ? " (queued)" : ""}`}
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
  const [force, setForce] = useState(false)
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
      title={`Drain ${node.name}`}
      description="Cordons the node and evicts its pods through the Eviction API, so PodDisruptionBudgets hold. The node stays cordoned afterwards."
      submitLabel="Drain node"
      submitDisabled={!plan || blocked}
      onSubmit={async () => {
        await actions.drain(node, force)
        onClose()
      }}
    >
      {error ? <Notice tone="danger" title="Couldn’t read the node’s pods">{error}</Notice> : null}
      {!plan && !error ? <SkeletonLines lines={3} label="Checking the node’s pods" /> : null}
      {plan ? (
        <>
          <p className={styles.hint}>
            {plural(plan.evict.length, "pod")} evicted, {plan.skipped.length} left alone (DaemonSets, static pods, finished pods).
          </p>
          {plan.blockers.length > 0 ? (
            <Notice tone="warning" title="Pods no controller would recreate">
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
            <CheckboxField label="Delete these pods too (they are lost)" checked={force} onCheckedChange={(checked: boolean) => setForce(checked)} />
          ) : null}
        </>
      ) : null}
    </TaskDialog>
  )
}

function AddNodesDialog({ servers, actions, onClose }: { servers: readonly Server[]; actions: ClusterActions; onClose: () => void }) {
  const [picks, setPicks] = useState<Record<string, NodeRole | undefined>>({})
  const [errors, setErrors] = useState<Record<string, string>>({})
  const chosen = Object.entries(picks).filter(([, role]) => role)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
      title="Add nodes"
      description="Each server joins over the mesh with a token that pins the cluster’s CA. Going from one control-plane node to three means adding two at once."
      submitLabel={chosen.length > 0 ? `Add ${plural(chosen.length, "node")}` : "Add nodes"}
      submitDisabled={chosen.length === 0}
      onSubmit={async () => {
        setErrors({})
        try {
          await actions.addNodes(chosen.map(([id, role]) => ({ server_id: id, role: role ?? "agent" })))
          onClose()
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return false
        }
      }}
    >
      {servers.length === 0 ? (
        <p className={styles.hint}>Every online server is already a node. Add a server to the pool first.</p>
      ) : (
        <ul className={styles.picks}>
          {servers.map((s) => (
            <li key={s.id} className={styles.pick}>
              <span className={styles.pickName}>
                {s.name}
                {s.is_control_plane ? <Tag>Control plane host</Tag> : null}
              </span>
              <Segmented
                aria-label={`Add ${s.name} as`}
                value={picks[s.id] ?? "none"}
                onValueChange={(value) => setPicks({ ...picks, [s.id]: value === "none" ? undefined : value === "server" ? "server" : "agent" })}
                options={[
                  { value: "none", label: "Skip" },
                  { value: "agent", label: "Worker" },
                  { value: "server", label: "Control plane" },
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
  const [target, setTarget] = useState<string | null>(null)
  const [plan, setPlan] = useState<UpgradePlan | null>(null)
  const [problem, setProblem] = useState<string | null>(null)
  const [confirming, setConfirming] = useState(false)
  const choose = (value: string | null) => {
    setTarget(value)
    setPlan(null)
    setProblem(null)
    if (value) {
      actions
        .upgradePlan(value)
        .then(setPlan)
        .catch((caught: unknown) => setProblem(errorMessage(caught)))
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
        description={current ? `Now ${current}. One minor version at a time; every node must be Ready.` : undefined}
        submitLabel="Review upgrade"
        submitDisabled={!plan}
        onSubmit={() => {
          setConfirming(true)
          return false
        }}
      >
        <FormField label="Version" name="version">
          <SelectInput value={target} onValueChange={choose} options={options} placeholder="Choose a version" />
        </FormField>
        {problem ? <Notice tone="warning" title="This upgrade isn’t possible now">{problem}</Notice> : null}
        {plan ? (
          <ol className={styles.plan} aria-label="Upgrade order">
            {plan.steps.map((s) => (
              <li key={s.node}>
                <span className={styles.pickName}>{s.node}</span> <span className={styles.hint}>{s.role === "server" ? "control plane" : "worker"}</span>{" "}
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
          description={`${plural(plan.steps.length, "node")} are drained and upgraded one at a time. Pods move while their node upgrades.`}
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
