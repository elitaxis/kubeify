import { api } from "@/lib/api"
import type { CreateResourceRequest, Resource, ResourceSpec } from "@/lib/api/types"

export interface ResourceChange {
  name?: string
  slug?: string
  description?: string
  placement?: Resource["placement"]
  spec?: ResourceSpec
  image_updates?: CreateResourceRequest["image_updates"]
  files?: { path: string; content: string }[]
}

// The last change of each resource, done or not: the next one waits for it.
const queues = new Map<string, Promise<unknown>>()

// Changes a resource. PATCH replaces the spec as a whole, so a section can't send the copy its page loaded: another
// section (or tab, or an automatic image update) may have changed the rest since. Changes to one resource run one after
// the other, and each is made on what is stored at that moment.
export function updateResource(id: string, change: (stored: Resource) => ResourceChange): Promise<Resource> {
  const run = (queues.get(id) ?? Promise.resolve()).then(async () => {
    const stored = await api.get<Resource>(`/resources/${id}`)
    return api.patch<Resource>(`/resources/${id}`, change(stored))
  })
  const settled = run.catch(() => undefined)
  queues.set(id, settled)
  void settled.then(() => {
    if (queues.get(id) === settled) queues.delete(id)
  })
  return run
}
