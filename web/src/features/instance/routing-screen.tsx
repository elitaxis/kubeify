"use client"

import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { ConfirmDialog, DestructiveConfirm } from "@/components/ui/dialog"
import { FormField, SwitchField, TextInput } from "@/components/ui/forms"
import { DetailList } from "@/components/ui/detail-list"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { WrappingStatus } from "@/features/cloudflare/wrapping-status"
import { notify } from "@/components/ui/toast"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { OriginFindings } from "@/features/shared/origin-findings"
import { PublishConfirm, publishesNow } from "@/features/shared/would-publish"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { InstanceOrigin, PanelCheck, RoutingSettings } from "@/lib/api/types"
import { invalidate, setCached, useApi } from "@/lib/data"
import styles from "@/features/shared/screens.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]
const KEY = "/instance/routing"

const certTone: Record<string, Tone> = { valid: "success", expiring: "warning", issuing: "progress", pending: "pending", failed: "danger", none: "idle" }
const dnsTone: Record<string, Tone> = { ok: "success", proxied: "success", mismatch: "warning", unresolved: "warning", unknown: "idle" }
const dnsLabel: Record<string, string> = { ok: "Points at the control plane", proxied: "Proxied to the control plane", mismatch: "Not pointing at the control plane", unresolved: "Not resolving", unknown: "Address unknown" }

export function RoutingScreen() {
  return (
    <>
      <PageHeader title="Domains" trail={trail} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <RoutingSettingsPanel />
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}

function RoutingSettingsPanel() {
  const settings = useApi<RoutingSettings>(KEY)
  if (settings.error) return <LoadError error={settings.error} onRetry={() => settings.reload()} what="domain settings" />
  if (!settings.data) return <SkeletonLines lines={8} label="Loading domain settings…" />
  return (
    <div>
      <PanelDomain
        key={`panel-${settings.data.panel_domain ?? ""}-${settings.data.panel_domain_pending ?? ""}-${settings.data.bootstrap_disabled}`}
        data={settings.data}
        onPending={() => settings.reload()}
      />
      <Ingress key={`ingress-${settings.data.ingress_hostname ?? ""}-${settings.data.route_from_any_server}`} data={settings.data} />
      <Cloudflare key={`cloudflare-${settings.data.behind_cloudflare}`} data={settings.data} />
      <GeneratedNames key={`names-${settings.data.preview_base_domain ?? ""}-${settings.data.sslip_enabled}`} data={settings.data} />
    </div>
  )
}

async function save(body: Record<string, unknown>): Promise<RoutingSettings> {
  const next = await api.put<RoutingSettings>(KEY, body)
  setCached(KEY, next)
  return next
}

function PanelDomain({ data, onPending }: { data: RoutingSettings; onPending: () => void }) {
  const [panel, setPanel] = useState(data.panel_domain ?? "")
  const [error, setError] = useState<string | undefined>()
  const [check, setCheck] = useState<PanelCheck | "checking" | null>(null)
  const [saving, setSaving] = useState(false)
  const changed = panel.trim().toLowerCase() !== (data.panel_domain ?? "")

  const runCheck = async () => {
    setCheck("checking")
    try {
      setCheck(await api.post<PanelCheck>(`${KEY}/panel-check`))
    } catch (caught) {
      setCheck(null)
      notify.error("Check failed", { description: errorMessage(caught) })
    }
  }

  const ready = check !== "checking" && check?.ready === true
  return (
    <Section id="panel-domain" title="Panel domain" layout="aside" description="The dashboard and API on port 443 under your own name, with a trusted certificate.">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setError(undefined)
          setSaving(true)
          try {
            await save({ panel_domain: panel.trim() })
            setCheck(null)
            notify.success(panel.trim() ? `Panel domain set to ${panel.trim().toLowerCase()}` : "Panel domain removed", {
              description: panel.trim() ? "Control-plane hosts route it within seconds; the certificate follows once DNS points at them." : "The bootstrap port serves the dashboard again.",
            })
          } catch (caught) {
            if (caught instanceof ApiError && caught.status === 412 && data.bootstrap_disabled) {
              // Kept as the pending name; the current one keeps serving.
              notify.warning("The panel domain stays for now", { description: errorMessage(caught) })
              onPending()
              return
            }
            const byField = fieldErrors(caught)
            setError(byField.panel_domain ?? (caught instanceof ApiError && caught.status === 409 ? errorMessage(caught) : undefined))
            if (!byField.panel_domain && !(caught instanceof ApiError && caught.status === 409)) notify.error("Couldn’t save", { description: errorMessage(caught) })
          } finally {
            setSaving(false)
          }
        }}
      >
        <FormField label="Domain" error={error} description="Point an A or AAAA record at the control-plane host first. Leave empty to use only the bootstrap port.">
          <TextInput mono value={panel} onValueChange={(next: string) => setPanel(next)} spellCheck={false} autoCapitalize="off" placeholder="kubeify.example.com" name="panel-domain" />
        </FormField>
        <div className={styles.formActions}>
          <Button type="submit" variant="primary" disabled={!changed || saving}>
            Save panel domain
          </Button>
          {data.panel_domain ? (
            <Button onClick={() => void runCheck()} disabled={check === "checking" || changed}>
              Check panel domain
            </Button>
          ) : null}
        </div>
      </form>
      {data.panel_domain_pending ? (
        <Notice
          tone="warning"
          title={`Switching to ${data.panel_domain_pending}`}
          action={
            <div className={styles.formActions}>
              <Button
                size="sm"
                variant="primary"
                onClick={async () => {
                  try {
                    await save({ panel_domain: data.panel_domain_pending })
                    notify.success(`Panel domain set to ${data.panel_domain_pending}`)
                  } catch (caught) {
                    notify.warning("Not ready yet", { description: errorMessage(caught) })
                  }
                }}
              >
                Switch now
              </Button>
              <Button
                size="sm"
                onClick={async () => {
                  try {
                    await save({ panel_domain: data.panel_domain ?? "" })
                    notify.success("Pending panel domain cancelled")
                  } catch (caught) {
                    notify.error("Couldn’t cancel", { description: errorMessage(caught) })
                  }
                }}
              >
                Cancel switch
              </Button>
            </div>
          }
        >
          The bootstrap port is closed, so the dashboard stays at {data.panel_domain} until {data.panel_domain_pending} answers over HTTPS with a trusted certificate. Both names are served meanwhile; the certificate is ordered
          once DNS points at the control plane.
        </Notice>
      ) : null}
      {check === "checking" ? <Status tone="progress" label="Checking DNS, certificate and HTTPS…" live /> : null}
      {check && check !== "checking" ? (
        <DetailList
          items={[
            { term: "DNS", value: <Status tone={check.dns.status === "proxied" && !check.instance_ok ? "idle" : (dnsTone[check.dns.status] ?? "idle")} label={check.dns.status === "proxied" && !check.instance_ok ? "Behind Cloudflare" : (dnsLabel[check.dns.status] ?? check.dns.status)} detail={check.dns.message} /> },
            { term: "Certificate", value: <Status tone={certTone[check.certificate] ?? "idle"} label={check.certificate === "valid" ? "Valid" : check.certificate} /> },
            {
              term: "HTTPS",
              value: (
                <Status
                  tone={check.https_ok && check.instance_ok ? "success" : "warning"}
                  label={!check.https_ok ? "Not answering yet" : check.instance_ok ? `https://${check.panel_domain} answers` : "Answers, but not from this Kubeify"}
                  detail={check.https_ok && !check.instance_ok ? "Another server answers for this name. Check its DNS records, and any proxy or old record in front of it." : undefined}
                />
              ),
            },
          ]}
        />
      ) : null}
      {data.panel_domain ? (
        <div className={styles.subBlock}>
          <p className={styles.muted}>
            {data.bootstrap_disabled
              ? "The bootstrap port no longer serves the dashboard. It still carries the agents’ join endpoint."
              : "The bootstrap port still serves the dashboard with the installer’s self-signed certificate."}
          </p>
          {data.bootstrap_disabled ? (
            <Button
              size="sm"
              onClick={async () => {
                try {
                  await save({ bootstrap_disabled: false })
                  notify.success("The bootstrap port serves the dashboard again")
                } catch (caught) {
                  notify.error("Couldn’t enable the bootstrap port", { description: errorMessage(caught) })
                }
              }}
            >
              Enable bootstrap port
            </Button>
          ) : (
            <DestructiveConfirm
              resourceName={data.panel_domain}
              resourceKind="panel domain"
              actionLabel="Disable bootstrap port"
              triggerSize="sm"
              disabledReason={ready ? undefined : "Run the panel domain check first; it must pass."}
              description="Only the panel domain will serve the dashboard. Kubeify checks the domain once more before closing the port:"
              consequences={[
                `The dashboard and API answer only at https://${data.panel_domain}.`,
                "The bootstrap port answers 403 for the dashboard; agents still join through it.",
                "If the domain stops working, run kubeify-server admin open-bootstrap in the server container on the control-plane host.",
              ]}
              onConfirm={async () => {
                try {
                  await save({ bootstrap_disabled: true, confirm: data.panel_domain })
                  notify.success("Bootstrap port disabled for the dashboard")
                } catch (caught) {
                  notify.error("The bootstrap port stays open", { description: errorMessage(caught) })
                }
              }}
            />
          )}
        </div>
      ) : null}
    </Section>
  )
}

// Route from any server (decision n60): every server's edge answers every domain and forwards it over the mesh to
// the server running the app, so DNS can point at any of them — typically one ingress name every domain CNAMEs to.
function Ingress({ data }: { data: RoutingSettings }) {
  const [anyServer, setAnyServer] = useState(data.route_from_any_server)
  const [ingress, setIngress] = useState(data.ingress_hostname ?? "")
  const [error, setError] = useState<string | undefined>()
  const next = ingress.trim().toLowerCase()
  const changed = anyServer !== data.route_from_any_server || next !== (data.ingress_hostname ?? "")
  return (
    <Section
      id="ingress"
      title="Ingress"
      layout="aside"
      description="Where DNS points. With routing from any server, a request for any domain can reach any Kubeify server: it is passed over the private mesh to the server that runs the app."
    >
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setError(undefined)
          try {
            await save({ route_from_any_server: anyServer, ingress_hostname: ingress.trim() })
            notify.success("Saved ingress settings", { description: "Every server’s edge router is updated within seconds." })
            await invalidate(KEY)
          } catch (caught) {
            const byField = fieldErrors(caught)
            setError(byField.ingress_hostname)
            if (!byField.ingress_hostname) notify.error("Couldn’t save", { description: errorMessage(caught) })
          }
        }}
      >
        <SwitchField
          label="Route from any server"
          description="Every server answers every domain and forwards it to the app’s server over the mesh (TLS passes through untouched; certificates stay on the app’s server). Needs the private mesh. Off: a domain works only on its own server’s address."
          checked={anyServer}
          onCheckedChange={(checked: boolean) => setAnyServer(checked)}
        />
        <FormField
          label="Ingress host name"
          error={error}
          description="A name whose A/AAAA records list one or more of your servers, e.g. prod.example.com. Domain setup then says to CNAME to it, and DNS checks accept it. Kubeify doesn’t manage its records."
        >
          <TextInput mono value={ingress} onValueChange={(value: string) => setIngress(value)} spellCheck={false} autoCapitalize="off" placeholder="prod.example.com" name="ingress-hostname" />
        </FormField>
        {next && !anyServer ? <Notice title="Only the servers it points at serve everything">With routing from any server off, a domain works only where its own server is.</Notice> : null}
        <div className={styles.formActions}>
          <Button type="submit" variant="primary" disabled={!changed}>
            Save ingress
          </Button>
        </div>
      </form>
    </Section>
  )
}

// Origin protection behind Cloudflare (decision n77): with the instance behind Cloudflare (automatically once a record
// Kubeify manages is proxied, n78; the switch is the override for DNS kept at Cloudflare by hand), edges and the panel read
// visitors from Cloudflare's headers, and servers set to Auto let only Cloudflare reach ports 80 and 443 once every
// name they answer is proxied. The exposure list says what still reveals an address.
const ORIGIN_KEY = "/instance/origin"

function Cloudflare({ data }: { data: RoutingSettings }) {
  const [behind, setBehind] = useState(data.behind_cloudflare)
  const origin = useApi<InstanceOrigin>(ORIGIN_KEY)
  return (
    <Section
      id="cloudflare"
      title="Cloudflare"
      layout="aside"
      description={
        <>
          Hide your servers’ addresses behind Cloudflare’s proxy (orange cloud), and let only Cloudflare reach ports 80 and 443. API tokens for your zones are under{" "}
          <Link className="link" href={"/settings/instance/cloudflare" as Route}>
            Cloudflare
          </Link>
          .
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          try {
            await save({ behind_cloudflare: behind })
            notify.success(behind ? "Behind Cloudflare" : "Not behind Cloudflare", { description: "Every server’s edge router restarts once, within seconds." })
            await invalidate(KEY)
            await invalidate(ORIGIN_KEY)
          } catch (caught) {
            notify.error("Couldn’t save", { description: errorMessage(caught) })
          }
        }}
      >
        {origin.data?.managed_proxied ? (
          <Status tone="success" label="Behind Cloudflare" detail="Names whose records Kubeify manages at Cloudflare are proxied: this turned on by itself." />
        ) : null}
        <SwitchField
          label={origin.data?.managed_proxied ? "Also treat names Kubeify doesn’t manage as proxied" : "Behind Cloudflare"}
          description="Turns on by itself once a record Kubeify manages through a Cloudflare connection is proxied. Turn it on yourself when you keep your names’ DNS at Cloudflare by hand: every name but sslip.io-style ones then counts as proxied. Servers believe Cloudflare’s X-Forwarded-For, so IP allowlists, rate limits and your apps see the visitor (anyone else still can’t claim an address), and the panel reads CF-Connecting-IP. Servers whose Cloudflare-only firewall is Auto let only Cloudflare reach ports 80 and 443 once every name they answer is proxied."
          checked={behind}
          onCheckedChange={(checked: boolean) => setBehind(checked)}
        />
        <div className={styles.formActions}>
          <Button type="submit" variant="primary" disabled={behind === data.behind_cloudflare}>
            Save
          </Button>
        </div>
      </form>
      {origin.error ? (
        <LoadError error={origin.error} onRetry={() => origin.reload()} what="origin exposure" />
      ) : origin.data ? (
        <div className={styles.subBlock}>
          <DetailList
            label="Cloudflare-only firewall per server"
            items={origin.data.servers.map((s) => ({
              term: s.server_name,
              value: (
                <WrappingStatus
                  tone={s.cloudflare_only_active ? "success" : "idle"}
                  label={s.cloudflare_only_active ? "Only Cloudflare on 80/443" : "Open to everyone"}
                  detail={s.cloudflare_only_active ? undefined : s.blockers[0]?.message}
                />
              ),
            }))}
          />
          {origin.data.exposures.length ? (
            <OriginFindings findings={origin.data.exposures} label="What reveals the instance" actions={{ ingress_unproxied: <ProxyIngressButton /> }} />
          ) : null}
        </div>
      ) : (
        <SkeletonLines lines={3} label="Loading origin exposure…" />
      )}
    </Section>
  )
}

// Setting a base or turning on sslip.io names also names, within seconds, every app already waiting for one
// (environments that publish every app, pull request previews), in every org. The API counts them (`would_publish`):
// the copy says how many, and saving asks first when it isn't none.
// The ingress host name is DNS only by default (names outside Cloudflare may point at it) and so lists the servers'
// addresses: one click proxies it (its `cloudflare_proxy`), when Kubeify manages its record.
function ProxyIngressButton() {
  const dns = useApi<{ ingress: string; names: { kind: string }[] }>("/instance/cloudflare/dns")
  const [open, setOpen] = useState(false)
  if (!dns.data || !dns.data.names.some((n) => n.kind === "ingress") || dns.data.ingress === "on") return null
  return (
    <>
      <Button size="sm" onClick={() => setOpen(true)}>
        Proxy it
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title="Proxy the ingress host name?"
        description="Cloudflare then hides the servers’ addresses behind it, and Kubeify’s proxied names point through it. Names outside your Cloudflare account that CNAME to it stop working (Cloudflare refuses a proxied target in another account)."
        confirmLabel="Proxy it"
        onConfirm={async () => {
          await api.put("/instance/cloudflare/dns", { ingress: "on" })
          await invalidate("/instance/cloudflare/dns")
          await invalidate("/instance/origin")
          notify.success("The ingress host name will be proxied", { description: "Its record turns proxied once its certificate is in place." })
        }}
      />
    </>
  )
}

function GeneratedNames({ data }: { data: RoutingSettings }) {
  const [base, setBase] = useState(data.preview_base_domain ?? "")
  const [sslip, setSslip] = useState(data.sslip_enabled)
  const [error, setError] = useState<string | undefined>()
  const [confirming, setConfirming] = useState(false)
  const nextBase = base.trim().toLowerCase()
  const changed = nextBase !== (data.preview_base_domain ?? "") || sslip !== data.sslip_enabled
  // What this save publishes: a new base names everything waiting without an org base (a superset of what sslip.io
  // names would), else turning sslip.io names on names what waits on servers with a public address.
  const waiting = nextBase && nextBase !== (data.preview_base_domain ?? "") ? data.would_publish?.base : sslip && !data.sslip_enabled ? data.would_publish?.sslip : undefined
  const submit = async () => {
    setError(undefined)
    try {
      const next = await save({ preview_base_domain: base.trim(), sslip_enabled: sslip })
      notify.success("Saved generated names", {
        description: waiting?.resources ? `Publishing ${waiting.resources === 1 ? "1 app" : `${waiting.resources} apps`} that waited for a name. Names already given out keep their host.` : "Names already given out keep their host.",
      })
      for (const warning of next.warnings ?? []) notify.warning("Names already under this base", { description: warning })
      await invalidate(KEY)
    } catch (caught) {
      const byField = fieldErrors(caught)
      const conflict = caught instanceof ApiError && caught.status === 409 ? errorMessage(caught) : undefined
      setError(byField.preview_base_domain ?? conflict)
      if (!byField.preview_base_domain && !conflict) notify.error("Couldn’t save", { description: errorMessage(caught) })
    }
  }
  const sslipNow = data.sslip_enabled ? null : publishesNow(data.would_publish?.sslip)
  const baseNow = data.preview_base_domain ? null : publishesNow(data.would_publish?.base)
  return (
    <Section id="generated-names" title="Generated names" layout="aside" description="Names for apps someone publishes with Generate domain, environments set to publish every app, and pull request previews. Apps stay private until then.">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          if (waiting?.resources) setConfirming(true)
          else await submit()
        }}
      >
        <FormField
          label="Wildcard base"
          error={error}
          description={`Needs a *.base DNS record pointing at your servers, e.g. apps.example.com gives web-production-shop.apps.example.com.${baseNow ? ` Setting one ${baseNow}.` : ""}`}
        >
          <TextInput mono value={base} onValueChange={(next: string) => setBase(next)} spellCheck={false} autoCapitalize="off" placeholder="apps.example.com" name="preview-base" />
        </FormField>
        <SwitchField
          label="sslip.io-style names without a base"
          description={`Lets apps be published under public names like web-production-shop.203-0-113-7.sslip.io, with no DNS setup. Turning it on ${sslipNow ?? "names only apps already waiting for one"}; any other app gets a name when someone generates one. A third-party DNS service sees every lookup, the names are guessable from the server’s address, and they’re served over plain HTTP too.`}
          checked={sslip}
          onCheckedChange={(checked: boolean) => setSslip(checked)}
        />
        {sslip && !base.trim() ? <Notice title="Fine for trying things out">For anything public, set a wildcard base you control.</Notice> : null}
        <div className={styles.formActions}>
          <Button type="submit" variant="primary" disabled={!changed}>
            Save generated names
          </Button>
        </div>
      </form>
      {waiting?.resources ? <PublishConfirm value={waiting} open={confirming} onOpenChange={setConfirming} confirmLabel="Save and publish" onConfirm={submit} /> : null}
    </Section>
  )
}
