// Keep the user's registry spelling and port. A tag belongs to the last path segment.
export function imageTag(image: string) {
  const [name = "", digest] = image.trim().split("@")
  const tagged = name.lastIndexOf(":") > name.lastIndexOf("/")
  const tag = tagged ? name.slice(name.lastIndexOf(":") + 1) : "latest"
  return { pinned: digest !== undefined, tag, reference: tagged ? name : `${name}:latest` }
}

// Omission leaves the existing schedule and permissions alone. Pinning a
// watched tag turns it off in the same save, even with a tag before the @.
export function imageUpdateChange(image: string, choice: boolean | null, stored = false) {
  const enabled = !imageTag(image).pinned && (choice ?? stored)
  return enabled === stored ? undefined : { enabled }
}
