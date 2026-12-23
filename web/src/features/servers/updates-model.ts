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

// The plan's notes arrive as plain sentences from the API and are shown as they are; the planned outage is left out
// because the dialog lists what stops.
export function planNote(note: string): string | null {
  return note.startsWith("Planned outage") ? null : note
}
