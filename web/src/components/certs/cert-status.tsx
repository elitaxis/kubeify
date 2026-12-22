"use client"

import { Status, type Tone } from "@/components/ui/status"
import type { HostCertStatus } from "@/features/certs/types"
import { useApi } from "@/lib/data"
import { formatDate, formatRelative } from "@/lib/format"
import styles from "./cert-status.module.css"

// One certificate state as a dot and a plain sentence. Shared by the certificate list and the Domains tab.
export function certStateTone(state: string): Tone {
  switch (state) {
    case "valid":
      return "success"
    case "expiring":
      return "warning"
    case "issuing":
      return "progress"
    case "failed":
    case "expired":
      return "danger"
    case "pending":
      return "pending"
    default:
      return "idle"
  }
}

export function certStateLabel(state: string, notAfter?: string | null): string {
  switch (state) {
    case "valid":
      return notAfter ? `Valid until ${formatDate(notAfter)}` : "Valid"
    case "expiring":
      return notAfter ? `Expires ${formatRelative(notAfter)}` : "Expiring"
    case "issuing":
      return "Getting a certificate"
    case "failed":
      return "Couldn’t get a certificate"
    case "expired":
      return "Expired"
    case "pending":
      return "Waiting for a certificate"
    default:
      return "No certificate"
  }
}

// The status of one host name, already loaded (lists render many at once).
export function CertStatusView({ status, compact = false }: { status: HostCertStatus; compact?: boolean }) {
  const label = certStateLabel(status.state, status.certificate?.not_after)
  const undelivered = (status.state === "valid" || status.state === "expiring") && status.deliveries.some((d) => !d.applied)
  return (
    <span className={styles.wrap}>
      <Status tone={certStateTone(status.state)} label={label} />
      {!compact && status.state === "failed" && status.reason ? <span className={styles.reason}>{status.reason}</span> : null}
      {!compact && undelivered ? <span className={styles.reason}>Not on every server yet</span> : null}
    </span>
  )
}

// The certificate status of a host name. Without `orgId` it asks for an instance-owned name (the panel domain).
export function CertStatus({ hostname, orgId, compact = false }: { hostname: string; orgId?: string | null; compact?: boolean }) {
  const base = orgId ? `/orgs/${orgId}/certificates/status` : "/instance/certificates/status"
  const { data, error } = useApi<{ items: HostCertStatus[] }>(hostname ? `${base}?hostnames=${encodeURIComponent(hostname)}` : null)
  const status = data?.items[0]
  if (error && !data) return <Status tone="idle" label="Can’t check the HTTPS certificate" />
  if (!status) return <Status tone="pending" label="Checking the HTTPS certificate…" />
  return <CertStatusView status={status} compact={compact} />
}
