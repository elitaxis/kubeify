// Search ranking shared by the add panel's list and the command palette: a name prefix first,
// then a word start, then a substring, then hidden keywords.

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
