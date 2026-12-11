import { DetailList } from "@/components/ui/detail-list"
import type { OriginFinding } from "@/lib/api/types"

// What reveals a server's address behind Cloudflare (decision n77): one ruled row per finding, named by what it is
// about (a host name, a port) or, for the server as a whole, by its kind.
const kindLabel: Record<string, string> = {
  web_ports_open: "Ports 80/443",
  firewall_unmanaged: "Host firewall",
  join_endpoint: "Join endpoint",
  panel_unproxied: "Panel domain",
  ingress_unproxied: "Ingress host name",
  sslip_enabled: "sslip.io names",
}

export function OriginFindings({ findings, label }: { findings: readonly OriginFinding[]; label: string }) {
  const seen = new Map<string, number>()
  const items = findings.map((f) => {
    const base = (kindLabel[f.kind] && !f.subject.includes(".") ? kindLabel[f.kind] : f.subject) || kindLabel[f.kind] || f.kind
    const n = (seen.get(base) ?? 0) + 1
    seen.set(base, n)
    return { term: n === 1 ? base : `${base} (${n})`, value: f.message }
  })
  return <DetailList label={label} items={items} termWidth="200px" />
}
