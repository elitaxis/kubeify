// Query strings stay plain text ("?environment=production&tab=logs"), as they have always been in shared links.
// The router's default would parse values as JSON ("?resource=123" as a number) and quote some when writing them.

// A name given twice keeps every value, in order, so an app's sign-in request says the same after a round trip (names may
// be grouped, and spaces written as "+").
export type RawSearch = Record<string, string | string[]>

export function parseSearch(text: string): RawSearch {
  const out: RawSearch = {}
  for (const [name, value] of new URLSearchParams(text)) {
    const seen = Object.hasOwn(out, name) ? out[name] : undefined
    out[name] = seen === undefined ? value : [...(Array.isArray(seen) ? seen : [seen]), value]
  }
  return out
}

export function stringifySearch(search: Record<string, unknown>): string {
  const params = new URLSearchParams()
  for (const [name, value] of Object.entries(search)) {
    for (const item of Array.isArray(value) ? value : [value]) {
      if (item !== undefined && item !== null) params.append(name, String(item))
    }
  }
  const text = params.toString()
  return text ? `?${text}` : ""
}

// `validateSearch` for a route: the parameters it reads, each a string when present (the first, when repeated).
// Anything else in the address is left alone.
export function searchParams<const Name extends string>(...names: Name[]) {
  return (search: Record<string, unknown>): { [N in Name]?: string } => {
    const out = { ...search } as Record<string, unknown>
    for (const name of names) {
      const value = Array.isArray(search[name]) ? search[name][0] : search[name]
      if (value === undefined || value === null) delete out[name]
      else out[name] = String(value)
    }
    return out as { [N in Name]?: string }
  }
}
