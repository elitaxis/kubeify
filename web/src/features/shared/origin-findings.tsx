import type { ReactNode } from "react"
import { DetailList } from "@/components/ui/detail-list"
import type { OriginFinding } from "@/lib/api/types"
import { sentenceStart } from "@/features/cloudflare/text"

// What reveals a server's address behind Cloudflare (decision n77): one ruled row per finding, named by what it is
// about (a host name, a port) or, for the server as a whole, by its kind.
const kindLabel: Record<string, string> = {
  web_ports_open: "Web ports (80 and 443)",
  firewall_unmanaged: "Server firewall",
  join_endpoint: "Address servers join at",
  panel_unproxied: "Kubeify’s web address",
  ingress_unproxied: "Shared address for all servers",
  sslip_enabled: "Instant addresses (sslip.io)",
}

// `actions`: a control shown with the findings of a kind (e.g. "Proxy it" for the ingress host name).
export function OriginFindings({
  findings,
  label,
  actions,
}: {
  findings: readonly OriginFinding[]
  label: string
  actions?: Partial<Record<string, ReactNode>>
}) {
  const seen = new Map<string, number>()
  const items = findings.map((f) => {
    const base = (kindLabel[f.kind] && !f.subject.includes(".") ? kindLabel[f.kind] : f.subject) || kindLabel[f.kind] || f.kind
    const n = (seen.get(base) ?? 0) + 1
    seen.set(base, n)
    const action = actions?.[f.kind]
    return {
      term: n === 1 ? base : `${base} (${n})`,
      value: action ? (
        <>
          {sentenceStart(f.message)} {action}
        </>
      ) : (
        sentenceStart(f.message)
      ),
    }
  })
  return <DetailList label={label} items={items} termWidth="200px" />
}
