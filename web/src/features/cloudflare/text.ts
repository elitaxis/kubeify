// Small text helpers for the Cloudflare and Domains screens. No React and no `@/` runtime imports, so the unit tests
// run this file directly.

// The first letter of a server message made upper case ("not verified end to end yet…" → "Not verified…"), unless
// the message starts with a host name or another identifier, which keep their case ("shop.example.com carries…").
export function sentenceStart(text: string | null | undefined): string {
  const s = (text ?? "").trim()
  if (!s) return s
  const first = s.split(/[\s,:;()]/, 1)[0] ?? ""
  if (/[._/@]/.test(first) || /\d/.test(first)) return s
  return s.charAt(0).toUpperCase() + s.slice(1)
}

// The Cloudflare zone of these that holds the name (the longest match), if any.
export function zoneOf(hostname: string, zones: Iterable<string>): string | undefined {
  const host = hostname.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "")
  if (!host) return undefined
  let best: string | undefined
  for (const zone of zones) {
    const z = zone.toLowerCase()
    if ((host === z || host.endsWith(`.${z}`)) && (!best || z.length > best.length)) best = z
  }
  return best
}

// What to do about DNS for a domain: nothing when a Cloudflare connection keeps its record (Kubeify creates it), else
// the record to create by hand.
export function dnsAdvice(managedZone: string | undefined, manual: string): string {
  if (!managedZone) return manual
  return `Kubeify creates and keeps this name’s DNS record at Cloudflare (zone ${managedZone}); there’s nothing to set up by hand.`
}
