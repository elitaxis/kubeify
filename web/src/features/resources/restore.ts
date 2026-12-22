import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Resource } from "@/lib/api/types"
import { invalidate } from "@/lib/data"

// Restoring brings a resource back stopped, never running: what it takes to have it work again. Storage only holds data.
function nextStep(resource: Resource): string | undefined {
  if (resource.kind === "volume") return undefined
  if (!resource.current_deployment_id) return "Deploy it to put it online."
  if (resource.kind === "cron") return "Start it to run it on its schedule again."
  return "Start it to put it back online."
}

// Brings a deleted resource back (`resource:delete`, the permission that deleted it) and says what that did, or why it
// didn't work. A toast either way: the list it comes back to doesn't say that it's stopped.
export async function restoreResource(resource: Pick<Resource, "id" | "name" | "environment_id">): Promise<boolean> {
  try {
    const restored = await api.post<Resource>(`/resources/${resource.id}/restore`)
    notify.success(`Restored ${restored.name}`, { description: nextStep(restored) })
    await invalidate(`/environments/${resource.environment_id}/resources`, `/resources/${resource.id}`)
    return true
  } catch (caught) {
    notify.error(`Couldn’t restore ${resource.name}`, { description: errorMessage(caught) })
    return false
  }
}
