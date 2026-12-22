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
      return { tone: "success", label: `Ready, ${cluster.ready_nodes} of ${cluster.node_count} servers`, detail }
    case "degraded":
      return { tone: "warning", label: `Degraded, ${cluster.ready_nodes} of ${cluster.node_count} servers ready`, detail }
    case "unreachable":
      return { tone: "danger", label: "Can’t be reached", detail }
    case "provisioning":
      return { tone: "progress", label: "Setting up", detail }
    case "upgrading":
      return { tone: "progress", label: "Upgrading", detail }
    case "deleting":
      return { tone: "progress", label: "Removing", detail }
    case "failed":
      return { tone: "danger", label: "Setup failed", detail }
    default:
      return { tone: "idle", label: cluster.status.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase()), detail }
  }
}

export function nodeTone(node: ClusterNode): Tone {
  if (node.state === "installing" || node.state === "upgrading" || node.state === "removing") return "progress"
  if (node.state === "pending") return "pending"
  if (node.status.health === "healthy") return "success"
  if (node.status.health === "warning") return "warning"
  return "danger"
}

// The API's node label ("Not ready, Memory pressure", "Ready, cordoned") in everyday words.
const nodeParts: Record<string, string> = {
  "Ready": "Ready",
  "Not ready": "Not ready",
  "Not reporting": "Not reporting",
  "Memory pressure": "low on memory",
  "Disk pressure": "low on disk space",
  "Too many processes": "too many processes",
  "Network unavailable": "network unavailable",
  "cordoned": "new apps paused",
}

export function nodeStatusText(label: string): string {
  return label
    .split(", ")
    .map((part) => nodeParts[part] ?? part)
    .join(", ")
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
      return node.observed_at ? nodeStatusText(node.status.label) : "Install failed"
    default:
      return nodeStatusText(node.status.label)
  }
}

export const kindLabel = (cluster: Cluster) => (cluster.kind === "k3s" ? "Created by Kubeify (k3s)" : "Imported")

export function version(cluster: Cluster): string | undefined {
  return cluster.kubernetes_version ?? cluster.k3s_version ?? undefined
}

const opNames: Record<string, string> = {
  provision: "Setting up the cluster",
  add_nodes: "Adding servers",
  remove_node: "Removing a server",
  drain: "Moving apps off a server",
  upgrade: "Upgrading the cluster",
  addons: "Installing Kubeify’s components",
  reconfigure: "Updating the servers’ image registry settings",
  uninstall: "Removing the cluster",
}

export const operationName = (op: ClusterOperation) => opNames[op.kind] ?? op.kind.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase())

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

// What each operation is called in the cluster's event messages ("Provisioning finished", "Upgrade failed: …"),
// as the event reads in words. Other messages come from the cluster itself and are shown as they are.
const eventOperations: { names: string[]; noun: string; done: string; failed: string }[] = [
  { names: ["Setup", "Provisioning", "provision"], noun: "Setup", done: "Setup finished", failed: "Setup failed" },
  { names: ["Adding servers", "Adding nodes", "add_nodes"], noun: "Adding servers", done: "Servers added", failed: "Adding servers failed" },
  { names: ["Removing a server", "Removing a node", "remove_node"], noun: "Removing a server", done: "Server removed", failed: "Removing the server failed" },
  { names: ["Moving apps off a server", "Draining a node", "drain"], noun: "Moving apps off a server", done: "Apps moved off the server", failed: "Moving apps off the server failed" },
  { names: ["Upgrade", "upgrade"], noun: "Upgrade", done: "Upgrade finished", failed: "Upgrade failed" },
  { names: ["Installing Kubeify’s components", "Installing Kubeify's components", "addons"], noun: "Installing Kubeify’s components", done: "Kubeify’s components installed", failed: "Installing Kubeify’s components failed" },
  { names: ["Updating server settings", "Reconfiguring the nodes", "reconfigure"], noun: "Updating server settings", done: "Server settings updated", failed: "Updating server settings failed" },
  { names: ["Removal", "Uninstall", "uninstall"], noun: "Removal", done: "Removal finished", failed: "Removal failed" },
]

export function eventText(message: string): string {
  const match = /^(.+?) (finished|failed|cancelled)(?:: (.*))?$/s.exec(message)
  const op = match ? eventOperations.find((candidate) => candidate.names.includes(match[1] ?? "")) : undefined
  if (!match || !op) return message.replace(/^./, (c) => c.toUpperCase())
  const [, , state, rest] = match
  const text = state === "finished" ? op.done : state === "failed" ? op.failed : `${op.noun} was cancelled`
  return rest ? `${text}: ${rest}` : text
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
