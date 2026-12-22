import type { Tone } from "@/components/ui/status"
import type { HostUpdateRun, MaintenanceWindow, UpdateItem } from "@/lib/api/types"

export const RUN_ACTIVE = ["scheduled", "queued", "running"] as const

export function runActive(run: Pick<HostUpdateRun, "state"> | null | undefined): boolean {
  return Boolean(run && (RUN_ACTIVE as readonly string[]).includes(run.state))
}

const runLabels: Record<string, { tone: Tone; label: string }> = {
  scheduled: { tone: "pending", label: "Waiting for the maintenance window" },
  queued: { tone: "pending", label: "Waiting for its turn" },
  running: { tone: "progress", label: "Running" },
  succeeded: { tone: "success", label: "Done" },
  failed: { tone: "danger", label: "Failed" },
  rolled_back: { tone: "warning", label: "Rolled back" },
  cancelled: { tone: "idle", label: "Cancelled" },
}

export function runStatus(run: Pick<HostUpdateRun, "state">): { tone: Tone; label: string } {
  return runLabels[run.state] ?? { tone: "idle", label: run.state }
}

const stepLabels: Record<string, Tone> = {
  pending: "idle",
  running: "progress",
  succeeded: "success",
  failed: "danger",
  rolled_back: "warning",
  skipped: "idle",
  cancelled: "idle",
}

const stepNames: Record<string, string> = {
  pending: "Waiting",
  running: "Running",
  succeeded: "Done",
  failed: "Failed",
  rolled_back: "Rolled back",
  skipped: "Skipped",
  cancelled: "Cancelled",
}

export function stepLabel(state: string): string {
  return stepNames[state] ?? state.replaceAll("_", " ")
}

export function stepTone(state: string): Tone {
  return stepLabels[state] ?? "idle"
}

// An item's label after another word: "Update web router", but "Update Docker".
export const inSentence = (label: string) => (/^(Operating system|Kernel|Web router|Main Kubeify)/.test(label) ? label.charAt(0).toLowerCase() + label.slice(1) : label)

export function runSummary(run: Pick<HostUpdateRun, "kind" | "items">): string {
  if (run.kind === "reboot") return "Restart"
  const labels = run.items.map((i) => (i.component === "os" && i.packages.length > 0 ? `${i.packages.length === 1 ? i.packages[0]?.name : `${i.packages.length} operating system packages`}` : i.label))
  return labels.join(", ")
}

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"] as const

export function weekdayOptions(): { value: number; label: string }[] {
  return WEEKDAYS.map((label, i) => ({ value: i + 1, label }))
}

// "Sat, Sun 02:00 for 2 h (Europe/Berlin)"
export function windowLabel(w: Pick<MaintenanceWindow, "weekdays" | "start_time" | "duration_minutes" | "timezone">): string {
  const days = w.weekdays.length === 7 ? "Every day" : w.weekdays.map((d) => WEEKDAYS[d - 1] ?? "?").join(", ")
  return `${days} ${w.start_time} for ${minutes(w.duration_minutes)} (${w.timezone})`
}

export function minutes(total: number): string {
  if (total < 60) return `${total} min`
  const h = Math.floor(total / 60)
  const m = total % 60
  return m === 0 ? `${h} h` : `${h} h ${m} min`
}

export function itemTone(item: UpdateItem): Tone {
  if (!item.update_available) return "success"
  return "warning"
}

// Only items this server's runs can update.
export function updatable(items: readonly UpdateItem[]): UpdateItem[] {
  return items.filter((i) => i.action === "update" && i.update_available)
}

const pruneKinds: Record<string, string> = { image: "Image", container: "Container", volume: "Storage volume", build_cache: "Build cache" }

// What kind of Docker object a disk clean-up candidate is, in words.
export function kindLabel(kind: string): string {
  return pruneKinds[kind] ?? kind.replaceAll("_", " ")
}

export function volumePhrase(n: number): string {
  return n === 1 ? "delete 1 volume" : `delete ${n} volumes`
}

export function shortVersion(v: string | null | undefined): string {
  if (!v) return "—"
  return v
}

// The plan's notes arrive as sentences from the API. Each known one is said once in plain words; the planned
// outage is left out because the dialog lists what stops. Unknown notes are shown as they are.
export function planNote(note: string): string | null {
  if (note.startsWith("Planned outage")) return null
  if (note.startsWith("The Docker Engine restarts; no Kubeify workloads")) return "Docker restarts. No Kubeify apps run on this server."
  if (note.startsWith("This server runs the control plane: the dashboard and API are unavailable")) return "This server runs Kubeify itself, so the dashboard is unavailable while Docker restarts."
  if (note.startsWith("This server runs the control plane: the dashboard and API are down")) return "This server runs Kubeify itself, so the dashboard is unavailable until it is back."
  const upgrade = /^Upgrades (.+?): control-plane nodes first/.exec(note)
  if (upgrade) return `Upgrades the cluster ${upgrade[1]} one server at a time, managers first. Each server has its apps moved off first, is upgraded and checked, then takes apps again. A server that fails gets its previous k3s back.`
  if (note.startsWith("The new kernel is only installed")) return "The new kernel is only installed. It runs after you restart the server, which you do separately."
  if (note.startsWith("This server's agent is older than the control plane")) {
    return "The Kubeify agent on this server is older than this Kubeify, so it doesn’t check what an update pulls in or stop at the end of a maintenance window. Update the agent first."
  }
  const node = /^Node (.+?) of cluster (.+?) is drained first/.exec(note)
  if (node) return `Apps on ${node[1]} (cluster ${node[2]}) are moved off first, and it takes apps again after the restart.`
  return note
}
