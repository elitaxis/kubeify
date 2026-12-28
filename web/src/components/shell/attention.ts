import { addressOf, type AppLink, type StaticPath } from "@/lib/links"

// "Needs attention": one entry per thing someone should look at, from GET /orgs/{id}/attention (or the gallery's
// samples). The shell marks the sidebar section and every sub-navigation item or tab whose page leads to it.
export type AttentionTone = "warning" | "danger"

export interface AttentionEntry {
  // Stable per thing ("backup_failed:<id>"), for React keys and tests.
  id: string
  // What it is ("backup_failed"), for grouping.
  kind?: string
  // The sidebar section it belongs to ("/settings").
  section: StaticPath
  // The page that shows it; sub-navigation items whose address contains this path get the same dot.
  link: AppLink
  tone: AttentionTone
  // One sentence: "Email isn’t set up".
  title: string
  // The quieter rest: "Invites and password resets can’t be sent."
  detail?: string
  // When it started or was last seen (ISO), for ordering and "2 h ago".
  at?: string | null
}

export interface AttentionMark {
  tone: AttentionTone
  count: number
}

const pathOf = (address: string) => address.split(/[?#]/)[0] ?? address
const entryPath = (entry: AttentionEntry) => pathOf(addressOf(entry.link))

function mark(entries: readonly AttentionEntry[]): AttentionMark | null {
  if (entries.length === 0) return null
  return { tone: entries.some((entry) => entry.tone === "danger") ? "danger" : "warning", count: entries.length }
}

export function sectionMark(entries: readonly AttentionEntry[] | undefined, section: string): AttentionMark | null {
  return mark((entries ?? []).filter((entry) => entry.section === section))
}

// Entries shown on `href` or a page under it. `exact` for index items ("/settings" is the overview, not all of
// Settings); `also` adds paths that count as the same item.
export function pathMark(entries: readonly AttentionEntry[] | undefined, href: string, { exact = false, also = [] }: { exact?: boolean; also?: readonly string[] } = {}): AttentionMark | null {
  const paths = [href, ...also].map(pathOf)
  return mark(
    (entries ?? []).filter((entry) => {
      const path = entryPath(entry)
      return paths.some((base) => path === base || (!exact && path.startsWith(`${base}/`)))
    }),
  )
}

// Each entry goes to the one href it belongs to: the longest that `contains` its path (by default the same path
// or one under it), so "/backups/kubeify" marks Kubeify itself and not also the Overview tab at "/backups".
export function marksByHref(entries: readonly AttentionEntry[] | undefined, hrefs: readonly string[], contains: (path: string, href: string) => boolean = (path, href) => path === href || path.startsWith(`${href}/`)): Map<string, AttentionMark> {
  const groups = new Map<string, AttentionEntry[]>()
  for (const entry of entries ?? []) {
    const path = entryPath(entry)
    let best: string | undefined
    for (const href of hrefs) {
      const base = pathOf(href)
      if (contains(path, base) && (!best || base.length > pathOf(best).length)) best = href
    }
    if (best) groups.set(best, [...(groups.get(best) ?? []), entry])
  }
  const out = new Map<string, AttentionMark>()
  for (const [href, list] of groups) {
    const found = mark(list)
    if (found) out.set(href, found)
  }
  return out
}

// "Settings — 2 items need attention": the accessible name of a marked link.
export function attentionLabel(label: string, found: AttentionMark | null): string {
  if (!found) return label
  return `${label} — ${found.count === 1 ? "1 item needs" : `${found.count} items need`} attention`
}

const toneOrder: Record<AttentionTone, number> = { danger: 0, warning: 1 }

// Problems first, then the newest.
export function sortAttention(entries: readonly AttentionEntry[]): AttentionEntry[] {
  return [...entries].sort((a, b) => toneOrder[a.tone] - toneOrder[b.tone] || (b.at ?? "").localeCompare(a.at ?? "") || a.title.localeCompare(b.title))
}
