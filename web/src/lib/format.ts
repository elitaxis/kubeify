const dateTime = new Intl.DateTimeFormat("en-US", { dateStyle: "medium", timeStyle: "short" })
const dateOnly = new Intl.DateTimeFormat("en-US", { dateStyle: "medium" })
const relative = new Intl.RelativeTimeFormat("en-US", { numeric: "auto" })

function parse(value: string | null | undefined): Date | null {
  if (!value) return null
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

export function formatDateTime(value: string | null | undefined): string {
  const date = parse(value)
  return date ? dateTime.format(date) : "—"
}

export function formatDate(value: string | null | undefined): string {
  const date = parse(value)
  return date ? dateOnly.format(date) : "—"
}

// A sortable, copyable timestamp for logs and audit entries: 2026-12-02 14:21:07 UTC.
export function formatTimestamp(value: string | null | undefined): string {
  const date = parse(value)
  if (!date) return "—"
  return `${date.toISOString().slice(0, 19).replace("T", " ")} UTC`
}

// Attributes for a <time> that shows the local, readable time and keeps the exact UTC time on hover:
// <time {...timeAttrs(value)}>{formatDateTime(value)}</time>
export function timeAttrs(value: string | null | undefined): { dateTime?: string; title?: string } {
  const date = parse(value)
  return date ? { dateTime: date.toISOString(), title: formatTimestamp(value) } : {}
}

export function formatRelative(value: string | null | undefined, now = Date.now()): string {
  const date = parse(value)
  if (!date) return "—"
  const seconds = Math.round((date.getTime() - now) / 1000)
  const abs = Math.abs(seconds)
  // A few minutes in the future is the server's clock running ahead, not something scheduled.
  if (abs < 45 || (seconds > 0 && seconds < 300)) return "Just now"
  if (abs < 3600) return capitalize(relative.format(Math.round(seconds / 60), "minute"))
  if (abs < 86_400) return capitalize(relative.format(Math.round(seconds / 3600), "hour"))
  if (abs < 86_400 * 30) return capitalize(relative.format(Math.round(seconds / 86_400), "day"))
  return dateOnly.format(date)
}

function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export function initials(name: string, email?: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean)
  if (words.length >= 2) return `${words[0]![0]}${words.at(-1)![0]}`.toUpperCase()
  if (words.length === 1) return words[0]!.slice(0, 2).toUpperCase()
  return (email ?? "?").slice(0, 2).toUpperCase()
}

export function plural(count: number, one: string, many = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`
}

// "Chrome on macOS" from a user agent string; good enough to tell sessions apart.
export function describeUserAgent(ua: string | null | undefined): string {
  if (!ua) return "Unknown device"
  const browser = /Edg\//.test(ua)
    ? "Edge"
    : /OPR\//.test(ua)
      ? "Opera"
      : /Firefox\//.test(ua)
        ? "Firefox"
        : /Chrome\//.test(ua)
          ? "Chrome"
          : /Safari\//.test(ua)
            ? "Safari"
            : /curl\//.test(ua)
              ? "curl"
              : "Browser"
  const os = /iPhone|iPad/.test(ua)
    ? "iOS"
    : /Android/.test(ua)
      ? "Android"
      : /Mac OS X/.test(ua)
        ? "macOS"
        : /Windows/.test(ua)
          ? "Windows"
          : /Linux/.test(ua)
            ? "Linux"
            : null
  return os ? `${browser} on ${os}` : browser
}

export function slugify(value: string): string {
  return value
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63)
}
