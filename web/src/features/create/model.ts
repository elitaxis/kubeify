import type { Route } from "next"
import type { Builder, GithubRepositoryView } from "@/lib/api/types"
import { slugify } from "@/lib/format"

// The add panel's place in the URL: `?new=` is the list, `?new=github&repo=owner/name` a repository, and so on.
export type AddStep = "list" | "github" | "git" | "image" | "compose" | "database" | "volume"

export interface AddQuery {
  step: AddStep
  repo?: string | null
  engine?: string | null
}

const STEPS: readonly AddStep[] = ["github", "git", "image", "compose", "database", "volume"]

export function readAddQuery(search: URLSearchParams): AddQuery | null {
  if (!search.has("new")) return null
  const raw = search.get("new") ?? ""
  const step = (STEPS as readonly string[]).includes(raw) ? (raw as AddStep) : "list"
  return { step, repo: step === "github" ? search.get("repo") : null, engine: step === "database" ? search.get("engine") : null }
}

export function writeAddQuery(params: URLSearchParams, query: AddQuery): void {
  params.set("new", query.step === "list" ? "" : query.step)
  if (query.step === "github" && query.repo) params.set("repo", query.repo)
  if (query.step === "database" && query.engine) params.set("engine", query.engine)
}

// Long values from the add panel (a pasted compose file) don't fit in a URL: "More options" leaves them in this
// tab's session storage for the full form.
export const PREFILL_KEY = "kubeify-new-resource-prefill"

// ---- The ranked list ----

export interface Rankable {
  // Names matched for prefix and word starts: a repository's short name, then owner/name.
  names: readonly string[]
  // Matched last, never shown: "pos" finds PostgreSQL by its label, "sql" by a keyword.
  keywords?: readonly string[]
}

function words(text: string): string[] {
  return text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
}

// 4 a name starts with the query, 3 a word in a name does, 2 a name contains it, 1 a hidden keyword matches it.
export function rankScore(item: Rankable, query: string): number {
  const q = query.trim().toLowerCase()
  if (!q) return 1
  const names = item.names.map((name) => name.toLowerCase())
  if (names.some((name) => name.startsWith(q))) return 4
  if (names.some((name) => words(name).some((word) => word.startsWith(q)))) return 3
  if (names.some((name) => name.includes(q))) return 2
  if ((item.keywords ?? []).some((keyword) => keyword.toLowerCase().startsWith(q) || keyword.toLowerCase().includes(q))) return 1
  return 0
}

// Stable: equal scores keep the list's own order (repositories latest push first, then databases, then the rest).
export function rank<T extends Rankable>(items: readonly T[], query: string): T[] {
  return items
    .map((item, index) => ({ item, index, score: rankScore(item, query) }))
    .filter((entry) => entry.score > 0)
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .map((entry) => entry.item)
}

// Latest push first, unknown last (the server sorts the same way with ?sort=pushed; this keeps merged lists in order).
export function byPushed(a: Pick<GithubRepositoryView, "pushed_at" | "full_name">, b: Pick<GithubRepositoryView, "pushed_at" | "full_name">): number {
  const pa = a.pushed_at ? Date.parse(a.pushed_at) : Number.NEGATIVE_INFINITY
  const pb = b.pushed_at ? Date.parse(b.pushed_at) : Number.NEGATIVE_INFINITY
  if (pa !== pb) return pb - pa
  return a.full_name.localeCompare(b.full_name)
}

export function repoName(fullName: string): string {
  return fullName.slice(fullName.lastIndexOf("/") + 1)
}

// "pushed 12 min ago", "pushed 3 days ago".
export function pushedAgo(iso: string | null | undefined, now: number): string | null {
  if (!iso || !now) return null
  const minutes = Math.max(0, Math.round((now - Date.parse(iso)) / 60_000))
  if (minutes < 1) return "pushed just now"
  if (minutes < 60) return `pushed ${minutes} min ago`
  const hours = Math.round(minutes / 60)
  if (hours < 24) return `pushed ${hours} ${hours === 1 ? "hour" : "hours"} ago`
  const days = Math.round(hours / 24)
  if (days < 45) return `pushed ${days} ${days === 1 ? "day" : "days"} ago`
  // Whole calendar months between the push and now (Oct 6 → Dec 5 is one month, Dec 6 two).
  const then = new Date(Date.parse(iso))
  const at = new Date(now)
  let months = (at.getUTCFullYear() - then.getUTCFullYear()) * 12 + at.getUTCMonth() - then.getUTCMonth()
  if (at.getUTCDate() < then.getUTCDate()) months -= 1
  months = Math.max(1, months)
  if (months < 12) return `pushed ${months} ${months === 1 ? "month" : "months"} ago`
  const years = Math.floor(months / 12)
  return `pushed ${years} ${years === 1 ? "year" : "years"} ago`
}

// ---- Names ----

// A resource name that's free in the environment: "docs", else "docs-2", "docs-3"…
export function freeName(base: string, taken: readonly string[]): string {
  const slug = slugify(base) || "app"
  const used = new Set(taken)
  if (!used.has(slug)) return slug
  for (let i = 2; i < 100; i++) if (!used.has(`${slug}-${i}`)) return `${slug}-${i}`
  return `${slug}-${Date.now() % 1000}`
}

// ---- Git URLs ----

export type GitUrlKind = "ssh" | "https" | "unknown"

export function gitUrlKind(url: string): GitUrlKind {
  const value = url.trim()
  if (/^ssh:\/\//i.test(value) || /^[\w.-]+@[\w.-]+:/.test(value)) return "ssh"
  if (/^https?:\/\/[^/\s]+\/\S+/i.test(value)) return "https"
  return "unknown"
}

// "https://git.example.com/acme/api.git" → "api".
export function nameFromUrl(url: string): string {
  const trimmed = url.trim().replace(/\/+$/, "").replace(/\.git$/i, "")
  const at = Math.max(trimmed.lastIndexOf("/"), trimmed.lastIndexOf(":"))
  return at === -1 ? "" : trimmed.slice(at + 1)
}

// ---- Variables ----

// Names in a pasted .env, in order, each once (comments, blank lines and `export` ignored).
export function dotenvNames(text: string): string[] {
  const out: string[] = []
  for (const raw of text.split("\n")) {
    const line = raw.trim().replace(/^export\s+/, "")
    if (!line || line.startsWith("#")) continue
    const at = line.indexOf("=")
    if (at <= 0) continue
    const name = line.slice(0, at).trim()
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) && !out.includes(name)) out.push(name)
  }
  return out
}

// Compose variables that don't need a value: every place the file uses them has a default (`${NAME:-x}` or
// `${NAME-x}`). One bare `${NAME}`, `$NAME` or `${NAME:?error}` anywhere makes it required. `$$` is a literal dollar.
export function composeDefaults(text: string): Set<string> {
  const allDefaulted = new Map<string, boolean>()
  for (const match of text.matchAll(/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)([^}]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g)) {
    if (match.index > 0 && text[match.index - 1] === "$") continue
    const name = (match[1] ?? match[3])!
    const defaulted = /^:?-/.test(match[2] ?? "")
    allDefaulted.set(name, (allDefaulted.get(name) ?? true) && defaulted)
  }
  return new Set([...allDefaulted].filter(([, defaulted]) => defaulted).map(([name]) => name))
}

// ---- Compose field paths to lines ----

// The line a field path like `compose/services/umami/ports/0` points at in the pasted YAML, by indentation:
// block mappings and `- ` sequences, the shapes compose files use. Null when the exact path can't be followed
// (flow style, anchors, multi-line scalars): then the path and message are shown without a line.
export function lineForPath(text: string, field: string): number | null {
  const segments = field.replace(/^compose\/?/, "").split("/").filter(Boolean)
  if (segments.length === 0) return null
  const lines = text.split("\n")
  const info = lines.map((raw) => {
    const trimmed = raw.trim()
    if (!trimmed || trimmed.startsWith("#")) return null
    const indent = raw.length - raw.trimStart().length
    let rest = raw.slice(indent)
    let content = indent
    for (let dash = /^-(\s+|$)/.exec(rest); dash; dash = /^-(\s+|$)/.exec(rest)) {
      content += dash[0].length
      rest = rest.slice(dash[0].length)
    }
    return { indent, content, dash: content !== indent, rest }
  })
  let from = 0
  let to = lines.length
  let found: number | null = null
  for (const segment of segments) {
    const index = /^\d+$/.test(segment) ? Number(segment) : null
    let level: number | null = null
    let seen = 0
    let hit = -1
    for (let i = from; i < to; i++) {
      const line = info[i]
      if (!line) continue
      const measure = index === null ? line.content : line.indent
      level ??= measure
      if (measure < level) break
      if (measure > level) continue
      if (index !== null) {
        if (!line.dash) continue
        if (seen === index) {
          hit = i
          break
        }
        seen += 1
      } else {
        const match = /^(["']?)([^"':]+)\1\s*:(\s|$)/.exec(line.rest)
        if (match && match[2]!.trim() === segment) {
          hit = i
          break
        }
      }
    }
    if (hit === -1) return null
    found = hit
    const own = info[hit]!
    // A key's block is what's indented deeper than the key; a sequence item's starts on its dash line.
    const edge = index === null ? own.content : own.indent
    let end = to
    for (let i = hit + 1; i < to; i++) {
      const line = info[i]
      if (line && line.indent <= edge) {
        end = i
        break
      }
    }
    from = index === null ? hit + 1 : hit
    to = end
  }
  return found === null ? null : found + 1
}

// ---- Builders ----

export const builderLabel: Record<Builder, string> = { auto: "auto", dockerfile: "Dockerfile", railpack: "Railpack" }

// A short summary for a folded section: "root / · builder auto".
export function buildSummary(root: string, builder: Builder): string {
  return `root ${root.trim() || "/"} · builder ${builder}`
}

export function newHref(base: string, query: AddQuery): Route {
  const url = new URL(base, "http://x")
  writeAddQuery(url.searchParams, query)
  return `${url.pathname}?${url.searchParams.toString()}` as Route
}

// Service names of a compose file, in file order: the keys under the top-level `services:`.
export function composeServiceNames(text: string): string[] {
  const lines = text.split("\n")
  const start = lines.findIndex((line) => /^services\s*:\s*(#.*)?$/.test(line))
  if (start === -1) return []
  const out: string[] = []
  let level: number | null = null
  for (const raw of lines.slice(start + 1)) {
    if (!raw.trim() || raw.trim().startsWith("#")) continue
    const indent = raw.length - raw.trimStart().length
    if (indent === 0) break
    level ??= indent
    if (indent !== level) continue
    const match = /^(["']?)([^"':\s]+)\1\s*:/.exec(raw.trim())
    if (match) out.push(match[2]!)
  }
  return out
}

// Compose variables that must be plain: a use found, for certain, in a service field other than `environment` (an
// image tag, a port, a command). The server refuses secrets there; everywhere else, and in any shape this reader
// doesn't follow (flow maps, anchors, multi-line values), a variable stays a secret.
export function composePlainNames(text: string): Set<string> {
  const plain = new Set<string>()
  // Open keys by indentation; `open` marks a key with nothing after its colon (its value is the block below).
  const stack: { indent: number; key: string; open: boolean }[] = []
  for (const raw of text.split("\n")) {
    const trimmed = raw.trim()
    if (!trimmed || trimmed.startsWith("#")) continue
    const indent = raw.length - raw.trimStart().length
    const item = trimmed.startsWith("- ") || trimmed === "-"
    while (stack.length) {
      const top = stack[stack.length - 1]!
      // `key:` followed by `- item` at the same indentation: an indentless sequence, still inside the key.
      if (item && top.indent === indent && top.open) break
      if (top.indent >= indent) stack.pop()
      else break
    }
    const match = /^(["']?)([^"':\s{}[\],]+)\1\s*:(\s|$)/.exec(trimmed)
    const key = match ? match[2]! : null
    const path = [...stack.map((entry) => entry.key), ...(key ? [key] : [])]
    const field = path[0] === "services" && path.length >= 3 ? path[2] : null
    if (field && field !== "environment") {
      for (const use of raw.matchAll(/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|([A-Za-z_][A-Za-z0-9_]*))/g)) {
        if (use.index > 0 && raw[use.index - 1] === "$") continue
        plain.add((use[1] ?? use[2])!)
      }
    }
    if (key) stack.push({ indent, key, open: /:\s*(#.*)?$/.test(trimmed) })
  }
  return plain
}

// check_repo_path on the server: a relative path inside the repository (no leading '/' or '-', no '..', no '\').
export function repoPathProblem(path: string): string | null {
  if (!path) return null
  // Control characters as Rust's char::is_control sees them: C0, DEL and C1.
  if (path.length > 1024 || path.startsWith("/") || path.startsWith("-") || path.includes("\\") || /[\u0000-\u001f\u007f-\u009f]/.test(path) || path.split("/").includes("..")) {
    return "A relative path inside the repository: no leading /, no .."
  }
  return null
}
