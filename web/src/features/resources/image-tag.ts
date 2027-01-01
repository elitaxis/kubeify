const DIGEST_RE = /^(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$/

// Keep the user's registry spelling and port. A tag belongs to the last path segment.
export function imageTag(image: string) {
  const trimmed = image.trim()
  const at = trimmed.indexOf("@")
  const name = at === -1 ? trimmed : trimmed.slice(0, at)
  const digest = at === -1 ? undefined : trimmed.slice(at + 1)
  const tagged = name.lastIndexOf(":") > name.lastIndexOf("/")
  const repo = tagged ? name.slice(0, name.lastIndexOf(":")) : name
  const tag = tagged ? name.slice(name.lastIndexOf(":") + 1) : "latest"
  const pinned = Boolean(repo && tag) && digest !== undefined && DIGEST_RE.test(digest)
  return { pinned, tag, reference: tagged ? name : `${name}:latest` }
}

// Omission leaves the existing schedule and permissions alone. Pinning a
// watched tag turns it off in the same save when the source itself changed to
// that pin; an already-pinned resource stays clean until edited.
export function imageUpdateChange(image: string, choice: boolean | null, stored = false, sourceChanged = true) {
  if (imageTag(image).pinned) {
    if (choice === false && stored) return { enabled: false }
    return sourceChanged && stored ? { enabled: false } : undefined
  }
  const enabled = choice ?? stored
  return enabled === stored ? undefined : { enabled }
}
