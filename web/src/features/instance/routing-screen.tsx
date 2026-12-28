import { useSelector } from "@tanstack/react-form"
import { useRef, useState } from "react"
import { saveForm, submitDialog, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { ConfirmDialog, DestructiveConfirm } from "@/components/ui/dialog"
import { Disclosure } from "@/components/ui/disclosure"
import { DetailList } from "@/components/ui/detail-list"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { WrappingStatus } from "@/features/cloudflare/wrapping-status"
import { announce } from "@/components/ui/announce"
import { startSave } from "@/components/ui/save-result"
import { notify } from "@/components/ui/toast"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { OriginFindings } from "@/features/shared/origin-findings"
import { PublishConfirm, publishesNow } from "@/features/shared/would-publish"
import { sentenceStart } from "@/features/cloudflare/text"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { InstanceOrigin, PanelCheck, RoutingSettings } from "@/lib/api/types"
import { invalidate, setCached, useApi } from "@/lib/data"
import styles from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"
import { DnsRecord } from "./dns-record"

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]
const KEY = "/instance/routing"

const certTone: Record<string, Tone> = { valid: "success", expiring: "warning", issuing: "progress", pending: "pending", failed: "danger", none: "idle" }
const dnsTone: Record<string, Tone> = { ok: "success", proxied: "success", mismatch: "warning", unresolved: "warning", unknown: "idle" }
const dnsLabel: Record<string, string> = { ok: "Points at the main Kubeify server", proxied: "Reaches the main Kubeify server through a proxy", mismatch: "Not pointing at the main Kubeify server", unresolved: "No record found yet", unknown: "Address unknown" }
const certLabel: Record<string, string> = { valid: "Valid", expiring: "Expiring soon", issuing: "Being issued", pending: "Waiting", failed: "Failed", none: "None yet" }

export function RoutingScreen() {
  return (
    <>
      <PageHeader title="Addresses" trail={trail} />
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
  if (settings.error) return <LoadError error={settings.error} onRetry={() => settings.reload()} what="address settings" />
  if (!settings.data) return <SkeletonLines lines={8} label="Loading address settings…" />
  return (
    <div>
      <KeepDraft version={`panel-${settings.data.panel_domain ?? ""}-${settings.data.panel_domain_pending ?? ""}-${settings.data.bootstrap_disabled}`}>
        <PanelDomain data={settings.data} onPending={() => settings.reload()} />
      </KeepDraft>
      <KeepDraft version={`ingress-${settings.data.ingress_hostname ?? ""}-${settings.data.route_from_any_server}`}><Ingress data={settings.data} /></KeepDraft>
      <KeepDraft version={`cloudflare-${settings.data.behind_cloudflare}`}><Cloudflare data={settings.data} /></KeepDraft>
      <KeepDraft version={`names-${settings.data.preview_base_domain ?? ""}-${settings.data.sslip_enabled}`}><GeneratedNames data={settings.data} /></KeepDraft>
    </div>
  )
}

async function save(body: Record<string, unknown>): Promise<RoutingSettings> {
  const next = await api.put<RoutingSettings>(KEY, body)
  setCached(KEY, next)
  return next
}

// What to say at an address: its own error, or that something else has it.
function addressError(error: unknown, field: string): string | undefined {
  return fieldErrors(error)[field] ?? (error instanceof ApiError && error.status === 409 ? errorMessage(error) : undefined)
}

function PanelDomain({ data, onPending }: { data: RoutingSettings; onPending: () => void }) {
  const [check, setCheck] = useState<PanelCheck | "checking" | null>(null)
  const form = useAppForm({
    defaultValues: { panel_domain: data.panel_domain ?? "" },
    onSubmit: async ({ value }) => {
      await save({ panel_domain: value.panel_domain.trim() })
      setCheck(null)
    },
  })
  const panel = useSelector(form.store, (state) => state.values.panel_domain)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const changed = panel.trim().toLowerCase() !== (data.panel_domain ?? "")
  // Kept as the pending name; the current one keeps serving.
  const isKeptPending = (error: unknown) => error instanceof ApiError && error.status === 412 && data.bootstrap_disabled

  const runCheck = async () => {
    setCheck("checking")
    try {
      setCheck(await api.post<PanelCheck>(`${KEY}/panel-check`))
    } catch (caught) {
      setCheck(null)
      notify.error("Couldn’t run the check", { description: errorMessage(caught) })
    }
  }

  const ready = check !== "checking" && check?.ready === true
  return (
    <Section id="panel-domain" title="Dashboard address" layout="aside" description="Open the dashboard at your own address, with a trusted HTTPS certificate.">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          const attempt = startSave(event)
          try {
            const result = await submitDialog(form, { errorsFor: (error) => (isKeptPending(error) ? {} : { panel_domain: addressError(error, "panel_domain") }) })
            if (typeof result === "object") attempt.failed(errorMessage(result.refused), addressError(result.refused, "panel_domain"))
            else attempt.saved(panel.trim() ? "The main Kubeify server picks it up within seconds. The certificate follows once DNS points at it." : "The installer’s address serves the dashboard again.")
          } catch (caught) {
            if (isKeptPending(caught)) {
              notify.warning("The dashboard address stays for now", { description: errorMessage(caught) })
              onPending()
            } else attempt.failed(errorMessage(caught))
          }
        }}
      >
        <form.AppField name="panel_domain">
          {(field) => (
            <field.Text
              label="Address"
              description="Create the DNS record first. Leave empty to use only the installer’s address."
              mono
              spellCheck={false}
              autoCapitalize="off"
              placeholder="kubeify.example.com"
              name="panel-domain"
            />
          )}
        </form.AppField>
        {panel.trim() ? <DnsRecord type="A or AAAA" name={panel.trim().toLowerCase()} value={check && check !== "checking" && check.dns.expected.length > 0 ? check.dns.expected.join(", ") : <span>The IP address of the main Kubeify server</span>} /> : null}
        <SaveBar dirty={changed} pending={saving} primary saveLabel="Save dashboard address">
          {data.panel_domain ? (
            <Button onClick={() => void runCheck()} pending={check === "checking"} disabledReason={changed ? "Save the address first." : null}>
              Check address
            </Button>
          ) : null}
        </SaveBar>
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
                    announce(`Dashboard address set to ${data.panel_domain_pending}`)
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
                    announce("Switch cancelled")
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
          The installer’s address is closed, so the dashboard stays at {data.panel_domain} until {data.panel_domain_pending} answers over HTTPS with a trusted certificate. Both addresses work meanwhile. The certificate is ordered once DNS points at the main Kubeify server.
        </Notice>
      ) : null}
      {check === "checking" ? <Status tone="progress" label="Checking the DNS record, certificate and HTTPS…" live /> : null}
      {check && check !== "checking" ? (
        <DetailList
          items={[
            { term: "DNS record", value: <Status tone={check.dns.status === "proxied" && !check.instance_ok ? "idle" : (dnsTone[check.dns.status] ?? "idle")} label={check.dns.status === "proxied" && !check.instance_ok ? "Behind Cloudflare" : (dnsLabel[check.dns.status] ?? check.dns.status)} detail={check.dns.message} /> },
            { term: "Certificate", value: <Status tone={certTone[check.certificate] ?? "idle"} label={certLabel[check.certificate] ?? check.certificate.replace(/_/g, " ")} /> },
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
        <div className={styles.form}>
        <Disclosure title="Installer’s address" summary={data.bootstrap_disabled ? "Dashboard turned off" : "Dashboard still served"} defaultOpen={data.bootstrap_disabled}>
          <p className={styles.muted}>
            {data.bootstrap_disabled
              ? "The installer’s address no longer serves the dashboard. Servers still use it to join."
              : "The installer’s address still serves the dashboard with its self-signed certificate."}
          </p>
          <div>
            {data.bootstrap_disabled ? (
              <Button
                size="sm"
                onClick={async () => {
                  try {
                    await save({ bootstrap_disabled: false })
                    announce("The installer’s address serves the dashboard again")
                  } catch (caught) {
                    notify.error("Couldn’t turn the installer’s address back on", { description: errorMessage(caught) })
                  }
                }}
              >
                Turn on installer’s address
              </Button>
            ) : (
              <DestructiveConfirm
                resourceName={data.panel_domain}
                resourceKind="dashboard address"
                actionLabel="Turn off installer’s address"
                triggerSize="sm"
                disabledReason={ready ? undefined : "Check the dashboard address first; it must pass."}
                description="Only the dashboard address will serve the dashboard. Kubeify checks it once more before closing the installer’s address:"
                consequences={[
                  `The dashboard and API answer only at https://${data.panel_domain}.`,
                  "The installer’s address refuses the dashboard. Servers can still join through it.",
                  "If the dashboard address stops working, run kubeify-server admin open-bootstrap in the server container on the main Kubeify server.",
                ]}
                onConfirm={async () => {
                  try {
                    await save({ bootstrap_disabled: true, confirm: data.panel_domain })
                    announce("The installer’s address no longer serves the dashboard")
                  } catch (caught) {
                    notify.error("The installer’s address stays open", { description: errorMessage(caught) })
                  }
                }}
              />
            )}
          </div>
        </Disclosure>
        </div>
      ) : null}
    </Section>
  )
}

// Answer from any server (decision n60): every server's web router answers every domain and forwards it over the private
// network to the server running the app, so DNS can point at any of them: typically one shared address every domain
// CNAMEs to.
function Ingress({ data }: { data: RoutingSettings }) {
  const form = useAppForm({
    defaultValues: { route_from_any_server: data.route_from_any_server, ingress_hostname: data.ingress_hostname ?? "" },
    onSubmit: async ({ value }) => {
      await save({ route_from_any_server: value.route_from_any_server, ingress_hostname: value.ingress_hostname.trim() })
      void invalidate(KEY)
    },
  })
  const { route_from_any_server: anyServer, ingress_hostname: ingress } = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const next = ingress.trim().toLowerCase()
  const changed = anyServer !== data.route_from_any_server || next !== (data.ingress_hostname ?? "")
  return (
    <Section
      id="ingress"
      title="Shared address"
      layout="aside"
      description="One address your apps’ domains can point at, so any server can answer for any app."
    >
      <form
        className={styles.form}
        onSubmit={saveForm(form, { errorsFor: (error) => ({ ingress_hostname: fieldErrors(error).ingress_hostname }), note: "Every server’s web router is updated within seconds." })}
      >
        <form.AppField name="route_from_any_server">
          {(field) => (
            <field.Switch
              label="Answer from any server"
              description="Every server accepts every domain and passes it to the server running the app, over the private network. Off: a domain works only at its own server’s address."
            />
          )}
        </form.AppField>
        <form.AppField name="ingress_hostname">
          {(field) => (
            <field.Text
              label="Shared address"
              description="A name whose A or AAAA records list your servers, like prod.example.com. Kubeify doesn’t manage its records."
              mono
              spellCheck={false}
              autoCapitalize="off"
              placeholder="prod.example.com"
              name="ingress-hostname"
            />
          )}
        </form.AppField>
        {next ? <DnsRecord type="CNAME" name={<span>The app’s own domain</span>} value={next} /> : null}
        {next && !anyServer ? <Notice title="Answering from any server is off">A domain works only at its own server’s address, whatever the shared address says.</Notice> : null}
        <SaveBar dirty={changed} pending={saving} primary saveLabel="Save shared address" />
      </form>
    </Section>
  )
}

// Origin protection behind Cloudflare (decision n77): with Kubeify behind Cloudflare (automatically once a record
// Kubeify manages is proxied, n78; the switch is the override for DNS kept at Cloudflare by hand), web routers and the
// dashboard read visitors from Cloudflare's headers, and servers set to Auto let only Cloudflare reach ports 80 and 443
// once every name they answer is proxied. The exposure list says what still reveals an address.
const ORIGIN_KEY = "/instance/origin"

// Why a server's Cloudflare-only firewall isn't on. The API sends a kind with each reason: the known ones are said in
// plain words (crates/core/src/routing/origin.rs), any other keeps the API's own text.
const blockerWords: Record<string, string> = {
  turned_off: "The Cloudflare-only firewall is turned off for this server.",
  not_behind_cloudflare: "Kubeify isn’t marked as behind Cloudflare yet.",
  unproxied_name: "Some addresses this server answers don’t go through Cloudflare (listed below).",
  no_names: "This server doesn’t serve any web addresses.",
  no_ranges: "Kubeify has no usable list of Cloudflare’s address ranges.",
  agent_too_old: "This server’s Kubeify agent is too old to set up the firewall. Update it.",
}

function blockerText(blocker: { kind: string; message: string }): string {
  return blockerWords[blocker.kind] ?? sentenceStart(blocker.message)
}

function Cloudflare({ data }: { data: RoutingSettings }) {
  const form = useAppForm({
    defaultValues: { behind_cloudflare: data.behind_cloudflare },
    onSubmit: async ({ value }) => {
      await save({ behind_cloudflare: value.behind_cloudflare })
      void invalidate(KEY, ORIGIN_KEY)
    },
  })
  const behind = useSelector(form.store, (state) => state.values.behind_cloudflare)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const origin = useApi<InstanceOrigin>(ORIGIN_KEY)
  return (
    <Section
      id="cloudflare"
      title="Cloudflare proxy"
      layout="aside"
      description={
        <>
          Hide your servers’ addresses behind Cloudflare’s proxy (orange cloud) and let only Cloudflare reach ports 80 and 443. Connect your account under{" "}
          <Link className="link" to="/settings/instance/cloudflare">
            Cloudflare
          </Link>
          .
        </>
      }
    >
      <form className={styles.form} onSubmit={saveForm(form, { errorsFor: () => ({}), note: "Every server’s web router restarts once, within seconds." })}>
        {origin.data?.managed_proxied ? (
          <Status tone="success" label="Behind Cloudflare" detail="Addresses whose records Kubeify manages at Cloudflare go through Cloudflare, so this turned on by itself." />
        ) : null}
        <form.AppField name="behind_cloudflare">
          {(field) => (
            <field.Switch
              label={origin.data?.managed_proxied ? "Also treat addresses Kubeify doesn’t manage as going through Cloudflare" : "Behind Cloudflare"}
              description="Turns on by itself once a record Kubeify manages goes through Cloudflare. Turn it on yourself if you keep your DNS at Cloudflare by hand: every address except instant ones (sslip.io) then counts as going through Cloudflare."
            />
          )}
        </form.AppField>
        <Disclosure title="What this changes">
          <p className={styles.muted}>
            Servers trust Cloudflare’s <span className="mono">X-Forwarded-For</span> header, so allowed IP addresses, request limits and your apps see the real visitor (anyone else still can’t fake an address). The dashboard reads{" "}
            <span className="mono">CF-Connecting-IP</span>. Servers whose Cloudflare-only firewall is on Automatic let only Cloudflare reach ports 80 and 443 once every address they answer is proxied.
          </p>
        </Disclosure>
        <SaveBar dirty={behind !== data.behind_cloudflare} pending={saving} primary onDiscard={() => form.reset()} />
      </form>
      {origin.error ? (
        <LoadError error={origin.error} onRetry={() => origin.reload()} what="the server address check" />
      ) : origin.data ? (
        origin.data.servers.length === 0 && origin.data.exposures.length === 0 ? null : (
        <div className={styles.subBlock}>
          {origin.data.servers.length > 0 ? (
          <DetailList
            label="Cloudflare-only firewall per server"
            items={origin.data.servers.map((s) => ({
              term: s.server_name,
              value: (
                <WrappingStatus
                  tone={s.cloudflare_only_active ? "success" : "idle"}
                  label={s.cloudflare_only_active ? "Only Cloudflare can reach it" : "Open to everyone"}
                  detail={s.cloudflare_only_active ? undefined : s.blockers[0] ? blockerText(s.blockers[0]) : undefined}
                />
              ),
            }))}
          />
          ) : null}
          {origin.data.exposures.length ? (
            <OriginFindings findings={origin.data.exposures} label="What still shows your server addresses" actions={{ ingress_unproxied: <ProxyIngressButton /> }} />
          ) : null}
        </div>
        )
      ) : (
        <SkeletonLines lines={3} label="Checking what shows your server addresses…" />
      )}
    </Section>
  )
}

// Setting a base or turning on sslip.io names also names, within seconds, every app already waiting for one
// (environments that publish every app, pull request previews), in every org. The API counts them (`would_publish`):
// the copy says how many, and saving asks first when it isn't none.
// The shared address is DNS only by default (names outside Cloudflare may point at it) and so lists the servers'
// addresses: one click proxies it (its `cloudflare_proxy`), when Kubeify manages its record.
function ProxyIngressButton() {
  const dns = useApi<{ ingress: string; names: { kind: string }[] }>("/instance/cloudflare/dns")
  const [open, setOpen] = useState(false)
  if (!dns.data || !dns.data.names.some((n) => n.kind === "ingress") || dns.data.ingress === "on") return null
  return (
    <>
      <Button size="sm" onClick={() => setOpen(true)}>
        Send through Cloudflare
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title="Send the shared address through Cloudflare?"
        description="Cloudflare then hides the servers’ addresses behind it, and Kubeify’s addresses point through it. Domains outside your Cloudflare account that CNAME to it stop working (Cloudflare refuses a proxied target in another account)."
        confirmLabel="Send through Cloudflare"
        onConfirm={async () => {
          await api.put("/instance/cloudflare/dns", { ingress: "on" })
          await invalidate("/instance/cloudflare/dns")
          await invalidate("/instance/origin")
          notify.success("The shared address will go through Cloudflare", { description: "Its record goes through Cloudflare once its certificate is in place." })
        }}
      />
    </>
  )
}

function GeneratedNames({ data }: { data: RoutingSettings }) {
  const [confirming, setConfirming] = useState(false)
  const form = useAppForm({
    defaultValues: { preview_base_domain: data.preview_base_domain ?? "", sslip_enabled: data.sslip_enabled },
    onSubmit: async ({ value }) => {
      const next = await save({ preview_base_domain: value.preview_base_domain.trim(), sslip_enabled: value.sslip_enabled })
      for (const warning of next.warnings ?? []) notify.warning("Addresses already under this domain", { description: warning })
      void invalidate(KEY)
    },
  })
  const { preview_base_domain: base, sslip_enabled: sslip } = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const nextBase = base.trim().toLowerCase()
  const changed = nextBase !== (data.preview_base_domain ?? "") || sslip !== data.sslip_enabled
  // What this save publishes: a new base names everything waiting without an org base (a superset of what sslip.io
  // names would), else turning sslip.io names on names what waits on servers with a public address.
  const waiting = nextBase && nextBase !== (data.preview_base_domain ?? "") ? data.would_publish?.base : sslip && !data.sslip_enabled ? data.would_publish?.sslip : undefined
  // Read when the save starts, from Save or from the confirmation.
  const element = useRef<HTMLFormElement>(null)
  const submit = async () => {
    const attempt = startSave(element.current)
    try {
      const result = await submitDialog(form, { errorsFor: (error) => ({ preview_base_domain: addressError(error, "preview_base_domain") }) })
      if (typeof result === "object") attempt.failed(errorMessage(result.refused), addressError(result.refused, "preview_base_domain"))
      else attempt.saved(waiting?.resources ? `Publishing ${waiting.resources === 1 ? "1 app" : `${waiting.resources} apps`} that waited for an address. Addresses already given out stay the same.` : "Addresses already given out stay the same.")
    } catch (caught) {
      attempt.failed(errorMessage(caught))
    }
  }
  const sslipNow = data.sslip_enabled ? null : publishesNow(data.would_publish?.sslip)
  const baseNow = data.preview_base_domain ? null : publishesNow(data.would_publish?.base)
  return (
    <Section id="generated-names" title="Generated addresses" layout="aside" description="Addresses for apps someone publishes with Generate domain, environments set to publish every app, and pull request previews. Apps stay private until then.">
      <form
        ref={element}
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          if (waiting?.resources) setConfirming(true)
          else await submit()
        }}
      >
        <form.AppField name="preview_base_domain">
          {(field) => (
            <field.Text
              label="Domain for generated addresses"
              description={`Apps get addresses under it: apps.example.com gives web-production-shop.apps.example.com.${baseNow ? ` Setting one ${baseNow}.` : ""}`}
              mono
              spellCheck={false}
              autoCapitalize="off"
              placeholder="apps.example.com"
              name="preview-base"
            />
          )}
        </form.AppField>
        {base.trim() ? <DnsRecord type="A or AAAA" name={`*.${base.trim().toLowerCase()}`} value={<span>The IP addresses of your servers</span>} /> : null}
        <form.AppField name="sslip_enabled">
          {(field) => (
            <field.Switch
              label="Instant addresses (sslip.io)"
              description={`Publishes apps at public addresses like web-production-shop.203-0-113-7.sslip.io, with no DNS setup, when there’s no domain above. Turning it on ${sslipNow ?? "gives addresses only to apps already waiting for one"}; any other app gets one when someone generates it. A third-party DNS service sees every lookup, anyone can guess the addresses from the server’s IP address, and they’re served over plain HTTP too.`}
            />
          )}
        </form.AppField>
        {sslip && !base.trim() ? <Notice title="Fine for trying things out">For anything public, set a domain you control above.</Notice> : null}
        <SaveBar dirty={changed} pending={saving && !confirming} primary saveLabel="Save generated addresses" />
      </form>
      {waiting?.resources ? <PublishConfirm value={waiting} open={confirming} onOpenChange={setConfirming} confirmLabel="Save and publish" onConfirm={submit} /> : null}
    </Section>
  )
}
