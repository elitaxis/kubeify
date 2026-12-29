import { useNavigate } from "@tanstack/react-router"
import { useState } from "react"
import { certStateLabel, certStateTone } from "@/components/certs/cert-status"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { SettingsBody } from "@/features/settings/settings-body"
import { isNotFound, LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative, plural } from "@/lib/format"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import { linkTo } from "@/lib/links"
import styles from "./certs.module.css"
import { certSourceLabel, type Certificate } from "./types"

export function CertificateScreen({ id }: { id: string }) {
  const navigate = useNavigate()
  const { instanceAdmin } = useWorkspace()
  const key = `/certificates/${id}`
  const cert = useApi<Certificate>(key)
  // An order in flight finishes within a minute or two.
  usePolling(cert.data?.state === "issuing" || cert.data?.state === "pending" ? key : null, 3000)
  const perms = usePermissions({ orgId: cert.data?.org_id })
  const c = cert.data
  const instanceOwned = c ? c.org_id === null || c.org_id === undefined : false
  const canManage = c ? (instanceOwned ? instanceAdmin : perms.can("domain:manage")) : false
  const settingsLink = linkTo({ to: instanceOwned ? "/settings/instance/certificates" : "/settings/certificates" })
  const [renewing, setRenewing] = useState(false)
  const renew = async () => {
    setRenewing(true)
    try {
      await api.post(`/certificates/${id}/renew`)
      await invalidate(key)
      announce(c?.chain_pem ? "Renewal started" : "Order started")
    } catch (caught) {
      notify.error("Couldn’t start the order", { description: errorMessage(caught) })
    } finally {
      setRenewing(false)
    }
  }
  return (
    <>
      <PageHeader
        title={c?.name ?? (isNotFound(cert.error) ? "Certificate not found" : "Certificate")}
        trail={[
          { label: "Settings", link: linkTo({ to: "/settings" }) },
          { label: "Certificates", link: settingsLink },
        ]}
        status={c ? <Status tone={certStateTone(c.state)} label={certStateLabel(c.state, c.not_after)} /> : undefined}
        meta={
          c ? (
            <>
              <span>{certSourceLabel(c)}</span>
              <span>{c.issuer ? `Issued by ${c.issuer}` : "Not issued yet"}</span>
            </>
          ) : undefined
        }
        actions={
          c && canManage && (c.source === "acme" || c.source === "origin_ca") ? (
            <Button onClick={() => void renew()} pending={renewing} disabled={c.state === "issuing"}>
              {c.chain_pem ? "Renew now" : "Retry now"}
            </Button>
          ) : undefined
        }
      />
      <SettingsBody>
        {cert.error && !c ? (
          <LoadError error={cert.error} onRetry={() => cert.reload()} what="the certificate" notFound={{ what: "Certificate", link: settingsLink, label: "Go to Certificates" }} />
        ) : !c ? (
          <SkeletonLines lines={6} label="Loading the certificate…" />
        ) : (
          <>
            {c.state === "failed" && c.last_error ? (
              <Notice tone="danger" title="The last order failed" live>
                {c.last_error}
                {c.next_attempt_at ? <span className={styles.note}>Next attempt {formatDateTime(c.next_attempt_at)}.</span> : null}
              </Notice>
            ) : null}
            {c.state === "expiring" && c.source === "custom" ? (
              <Notice tone="warning" title="Upload a renewed certificate">
                Nobody renews uploaded certificates but you. This one expires {formatRelative(c.not_after)}.
              </Notice>
            ) : null}
            <Section id="details" title="Details">
              <DetailList
                termWidth="11rem"
                items={[
                  { term: "Serves", value: <span className="mono">{c.domains.join(", ")}</span> },
                  { term: "Names it covers", value: c.sans.length ? <span className="mono">{c.sans.join(", ")}</span> : "—" },
                  { term: "Valid from", value: formatDateTime(c.not_before) || "—" },
                  { term: "Expires", value: formatDateTime(c.not_after) || "—" },
                  ...(c.source === "acme" || c.source === "origin_ca"
                    ? [
                        { term: "Renewal", value: c.renew_after ? `Due ${formatRelative(c.renew_after)}` : "After the first issue" },
                        { term: "Ownership proved", value: c.source === "origin_ca" ? "Cloudflare Origin CA (trusted by Cloudflare only)" : c.challenge === "dns-01" ? "By DNS record" : "By web request" },
                        { term: "Key", value: c.key_type.replace("ecdsa_p", "ECDSA P-").replace("rsa", "RSA ") },
                      ]
                    : []),
                  { term: "Serial", value: c.serial ? <span className="mono">{c.serial}</span> : "—" },
                  { term: "Fingerprint (SHA-256)", value: c.fingerprint_sha256 ? <Copyable value={c.fingerprint_sha256} label="SHA-256 fingerprint" /> : "—" },
                ]}
              />
            </Section>
            {c.chain_pem ? (
              <Section id="chain" title="Certificate chain" description="The certificate first, then the ones that vouch for it. The private key is never shown.">
                <Copyable value={c.chain_pem} label="Certificate chain" variant="block" display={plural(c.chain_pem.split("BEGIN CERTIFICATE").length - 1, "certificate")} />
              </Section>
            ) : null}
            {canManage ? (
              <Section id="danger" title="Delete" layout="aside" className={styles.deleteSection}>
                <DestructiveConfirm
                  resourceName={c.name}
                  resourceKind="certificate"
                  actionLabel="Delete certificate"
                  triggerLabel="Delete certificate"
                  consequences={[
                    "Kubeify’s web router stops using it on every server.",
                    ...(c.source === "origin_ca"
                      ? [
                          "Kubeify orders a replacement for names that still need an Origin CA certificate.",
                          "Cloudflare revocation waits for affected servers to confirm the change. An offline server can delay it.",
                        ]
                      : ["Routed names it covered get a new one if automatic certificates are on. Otherwise they use the web router’s default certificate, which browsers don’t trust."]),
                  ]}
                  onConfirm={async () => {
                    await api.delete(`/certificates/${id}`, { confirm: c.name })
                    await invalidate((k) => k.includes("/certificates"))
                    navigate(settingsLink)
                  }}
                />
              </Section>
            ) : null}
          </>
        )}
      </SettingsBody>
    </>
  )
}
