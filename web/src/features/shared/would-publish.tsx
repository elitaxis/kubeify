"use client"

import { ConfirmDialog } from "@/components/ui/dialog"
import type { WouldPublish } from "@/lib/api/types"

// What giving generated names a base would publish right away (decision n56): apps waiting for a name because their
// environment publishes every app (a switch that can be on without a base), or because they belong to a pull request
// preview. The API counts them per scope (`would_publish` on `/instance/routing` and `/orgs/{id}/routing`), with
// names only of apps the caller may read. Turning a base on names them within seconds, so the action says so and asks
// first; with none waiting it says it publishes nothing.

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`
}

// "publishes nothing now" / "publishes 3 apps in 2 environments now". Null while the count is unknown (an older
// control plane, or still loading): then the copy names no number either way.
export function publishesNow(value: WouldPublish | null | undefined): string | null {
  if (!value) return null
  if (value.resources === 0) return "publishes nothing now"
  return `publishes ${plural(value.resources, "app", "apps")} in ${plural(value.environments, "environment", "environments")} now`
}

// "shop / production / web, shop / staging / orders and 2 more" (with the org first for instance-wide settings).
export function publishList(value: WouldPublish): string {
  const shown = value.examples.map((item) => [item.org, item.project, item.environment, item.resource].filter(Boolean).join(" / "))
  const more = value.resources - shown.length
  if (shown.length === 0) return `${plural(value.resources, "app", "apps")} you can’t see`
  return more > 0 ? `${shown.join(", ")} and ${more} more` : shown.join(", ")
}

// The plain confirm before an action that would publish apps now.
export function PublishConfirm({
  value,
  open,
  onOpenChange,
  confirmLabel,
  onConfirm,
}: {
  value: WouldPublish
  open: boolean
  onOpenChange: (open: boolean) => void
  confirmLabel: string
  onConfirm: () => Promise<void>
}) {
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      title={`Make ${plural(value.resources, "app", "apps")} public now?`}
      description={`This ${publishesNow(value)}: ${publishList(value)}.`}
      confirmLabel={confirmLabel}
      onConfirm={onConfirm}
    >
      <p>
        They’re waiting for an address because their environment makes every app public, or they belong to a pull request preview. Each gets a public address within seconds. Removing an address makes that app private again.
      </p>
    </ConfirmDialog>
  )
}
