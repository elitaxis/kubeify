// The API counts CPU in millicores and memory and storage in MiB. People see cores and MB or GB: the screens convert
// at the edge (`fromField` on the way in, rounded to the API's whole numbers) and keep the API's values in their drafts.
export const quotaDimensions = [
  { key: "max_resources", usage: "resources", label: "Resources", kind: "count", noun: ["resource", "resources"] },
  { key: "max_replicas", usage: "replicas", label: "Copies", kind: "count", noun: ["copy", "copies"] },
  { key: "max_cpu_millicores", usage: "cpu_millicores", label: "CPU", kind: "cores", noun: ["core", "cores"] },
  { key: "max_memory_mb", usage: "memory_mb", label: "Memory", kind: "mb", noun: ["MB", "MB"] },
  { key: "max_storage_mb", usage: "storage_mb", label: "Storage", kind: "mb", noun: ["MB", "MB"] },
] as const

export type QuotaKind = (typeof quotaDimensions)[number]["kind"]

// The number in the limit field, from the API's value.
export function toField(kind: QuotaKind, api: number | null): number | null {
  if (api === null) return null
  return kind === "cores" ? api / 1000 : api
}

// The API's value, from the number in the limit field.
export function fromField(kind: QuotaKind, value: number | null): number | null {
  if (value === null || Number.isNaN(value)) return null
  return kind === "cores" ? Math.round(value * 1000) : Math.round(value)
}

// Up to `places` decimals, no trailing zeros: 0.25, 1.5, 2.
const trimmed = (value: number, places: number) => String(Number(value.toFixed(places)))

// Memory and storage read in GB only where that is exact (a multiple of a quarter gigabyte), so the reading and the
// field's MB always agree: 1536 MB is "1.5 GB", 1100 MB stays "1100 MB".
export function inGigabytes(mb: number): boolean {
  return mb >= 1024 && mb % 256 === 0
}

// "0.25 cores", "512 MB", "1.5 GB", "3 resources": an amount in the API's units as people read it.
export function formatQuota(kind: QuotaKind, api: number, noun: readonly [string, string]): string {
  if (kind === "cores") return `${trimmed(api / 1000, 3)} ${api === 1000 ? noun[0] : noun[1]}`
  if (kind === "mb") return inGigabytes(api) ? `${trimmed(api / 1024, 2)} GB` : `${api} MB`
  return `${api} ${api === 1 ? noun[0] : noun[1]}`
}
