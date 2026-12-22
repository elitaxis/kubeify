// A problem the server found in a compose file, as one readable line: where ("web, image") and what ("The image is
// empty."). Known codes get a plain sentence; the API's own text is the fallback, capitalized, with its jargon softened.

export interface ComposeProblemLike {
  field: string
  code: string
  message: string
}

const sentences: Record<string, string> = {
  block_privileged: "Full control of the server (privileged) is blocked by the safety rules.",
  block_host_network: "Using the server’s network directly is blocked by the safety rules.",
  block_docker_socket_mounts: "Controlling Docker on the server is blocked by the safety rules.",
  block_host_path_mounts: "Reading and writing folders on the server is blocked by the safety rules.",
  block_root_user: "Running as the root user is blocked by the safety rules. Set a user that isn’t root.",
  require_pinned_digest: "The safety rules require an image with an exact version (digest).",
}

// Words the API uses for things this app calls something else.
export function plainer(text: string): string {
  return text
    .replace(/\bthe runtime policy\b/g, "the safety rules")
    .replace(/\bruntime policy\b/g, "safety rules")
    .replace(/\bimage reference\b/g, "image")
    .replace(/\bthe host network\b/g, "the server’s network")
}

function sentence(text: string): string {
  const trimmed = plainer(text.trim())
  if (!trimmed) return trimmed
  const capital = `${trimmed.charAt(0).toUpperCase()}${trimmed.slice(1)}`
  return /[.!?…]$/.test(capital) ? capital : `${capital}.`
}

function readable(segment: string): string {
  return segment.replace(/[_-]+/g, " ")
}

// "compose/services/web/source/image" → "web, image"; "spec/privileged" → "privileged".
export function problemWhere(field: string): string {
  const parts = field
    .replace(/^compose\//, "")
    .split("/")
    .filter(Boolean)
  if (parts[0] === "services" && parts[1]) {
    const rest = parts.slice(2).filter((part) => part !== "source")
    const last = rest.at(-1)
    return last ? `${parts[1]}, ${/^\d+$/.test(last) ? readable(rest.at(-2) ?? last) : readable(last)}` : parts[1]
  }
  const rest = parts.filter((part) => part !== "spec" && part !== "source")
  return rest.length ? readable(rest.at(-1)!) : ""
}

// The server sends the rule's name as the code for some checks and a generic code for others: the text tells.
const byMessage: [RegExp, string][] = [
  [/privileged containers are blocked/i, "block_privileged"],
  [/host network is blocked/i, "block_host_network"],
  [/container runtime socket/i, "block_docker_socket_mounts"],
  [/host path mounts .* are blocked/i, "block_host_path_mounts"],
  [/running as root is blocked/i, "block_root_user"],
]

export function problemText(problem: Pick<ComposeProblemLike, "code" | "message">): string {
  const named = byMessage.find(([pattern]) => pattern.test(problem.message))?.[1]
  if (named) return sentences[named]!
  if (sentences[problem.code]) return sentences[problem.code]!
  if (/^image reference is empty$/i.test(problem.message.trim())) return "The image is empty."
  return sentence(problem.message)
}

export function problemLine(problem: ComposeProblemLike): string {
  const where = problemWhere(problem.field)
  const text = problemText(problem)
  return where ? `${where}: ${text}` : text
}
