import type { Tone } from "@/components/ui/status"
import type { Cluster, ClusterNode, ClusterOperation } from "@/lib/api/types"

export const CLUSTERS_KEY = "/clusters"
export const POLL_MS = 5000

export const clusterKey = (id: string) => `/clusters/${id}`

export interface ClusterStatus {
  tone: Tone
  label: string
  detail?: string
}

// The cluster's status in plain words, its detail beside it.
export function clusterStatus(cluster: Cluster): ClusterStatus {
  const detail = cluster.status_message || undefined
  switch (cluster.status) {
    case "ready":
      return { tone: "success", label: `Ready, ${cluster.ready_nodes} of ${cluster.node_count} nodes`, detail }
    case "degraded":
      return { tone: "warning", label: `Degraded, ${cluster.ready_nodes} of ${cluster.node_count} nodes ready`, detail }
    case "unreachable":
      return { tone: "danger", label: "Unreachable", detail }
    case "provisioning":
      return { tone: "progress", label: "Provisioning", detail }
    case "upgrading":
      return { tone: "progress", label: "Upgrading", detail }
    case "deleting":
      return { tone: "progress", label: "Removing", detail }
    case "failed":
      return { tone: "danger", label: "Provisioning failed", detail }
    default:
      return { tone: "idle", label: cluster.status, detail }
  }
}

export function nodeTone(node: ClusterNode): Tone {
  if (node.state === "installing" || node.state === "upgrading" || node.state === "removing") return "progress"
  if (node.state === "pending") return "pending"
  if (node.status.health === "healthy") return "success"
  if (node.status.health === "warning") return "warning"
  return "danger"
}

export function nodeLabel(node: ClusterNode): string {
  switch (node.state) {
    case "installing":
      return "Installing k3s"
    case "upgrading":
      return `Upgrading to ${node.state_message}`
    case "removing":
      return "Leaving the cluster"
    case "pending":
      return "Waiting to install"
    case "failed":
      return node.observed_at ? node.status.label : "Install failed"
    default:
      return node.status.label
  }
}

export const kindLabel = (cluster: Cluster) => (cluster.kind === "k3s" ? "k3s by Kubeify" : "Imported")

export function version(cluster: Cluster): string | undefined {
  return cluster.kubernetes_version ?? cluster.k3s_version ?? undefined
}

const opNames: Record<string, string> = {
  provision: "Provisioning",
  add_nodes: "Adding nodes",
  remove_node: "Removing a node",
  drain: "Draining a node",
  upgrade: "Upgrade",
  addons: "Installing Kubeify’s components",
  reconfigure: "Updating the nodes’ registry settings",
  uninstall: "Uninstalling",
}

export const operationName = (op: ClusterOperation) => opNames[op.kind] ?? op.kind

export function operationTone(op: ClusterOperation): Tone {
  switch (op.state) {
    case "succeeded":
      return "success"
    case "failed":
      return "danger"
    case "cancelled":
      return "idle"
    case "queued":
      return "pending"
    default:
      return "progress"
  }
}

export interface Step {
  at: string
  node: string | null
  message: string
}

export function stepsOf(op: ClusterOperation): Step[] {
  return Array.isArray(op.steps) ? (op.steps as unknown as Step[]) : []
}

export function memory(capacity: Record<string, string>): string | undefined {
  const raw = capacity.memory
  if (!raw) return undefined
  const match = /^(\d+)Ki$/.exec(raw)
  if (!match) return raw
  return `${Math.round(Number(match[1]) / 1024 / 1024)} GiB`
}
