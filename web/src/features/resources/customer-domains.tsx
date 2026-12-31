// Customer domains (Cloudflare for SaaS, decision n79): this app's customers bring their own domains
// (`store.alice.test CNAME shop.example.com`); Cloudflare issues their certificates and Kubeify routes them here.
// The section switches it on (one of the app's own domains in a connected zone is the custom origin and CNAME
// target), lists each customer domain with Cloudflare's status, gives the exact records to hand to the customer,
// and mints a token limited to this app so the app can manage them itself.

import { ExternalLink } from "lucide-react"
import { useSelector } from "@tanstack/react-form"
import { useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { sendForm, submitDialog, useAppForm } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { ConfirmDialog, DialogDone, TaskDialog } from "@/components/ui/dialog"
import { FormField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { Status, type Tone } from "@/components/ui/status"
import { sentenceStart } from "@/features/cloudflare/text"
import { WrappingStatus } from "@/features/cloudflare/wrapping-status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { ReauthCancelled, useReauth } from "@/features/account/reauth"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { CreatedToken, CustomHostname, CustomHostnameList, CustomHostnameSettings, CustomerRecord } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { customerInstructions, customerRecords, hostnameNotes, words } from "./customer-domains-model"
import { useResource } from "./resource-screen"
import { ProjectTailscaleOnly } from "./tailscale-parts"
import styles from "./resources.module.css"

const stateTone: Record<string, Tone> = { pending: "progress", active: "success", failed: "danger", deleting: "idle", conflict: "danger" }
const stateLabel: Record<string, string> = {
  pending: "Being checked",
  active: "Active",
  failed: "Failed",
  deleting: "Removing",
  conflict: "Already at Cloudflare",
}
const setupTone: Record<string, Tone> = {
  ready: "success",
  unverified: "progress",
  action_required: "warning",
  error: "danger",
  off: "idle",
}
const setupLabel: Record<string, string> = {
  ready: "Ready",
  unverified: "Not verified yet",
  action_required: "Needs action",
  error: "Cloudflare unreachable",
  off: "Off",
}
const purposeLabel: Record<string, string> = {
  routing: "Sends the traffic",
  ownership: "Proves the name is theirs before the switch",
  certificate: "Lets Cloudflare issue the certificate",
}

function settingsKey(resourceId: string) {
  return `/resources/${resourceId}/custom-hostnames/settings`
}

function listKey(resourceId: string) {
  return `/resources/${resourceId}/custom-hostnames`
}

export function CustomerDomains() {
  const { resource, project, perms } = useResource()
  const settings = useApi<CustomHostnameSettings>(settingsKey(resource.id))
  const list = useApi<CustomHostnameList>(settings.data?.enabled ? listKey(resource.id) : null)
  const canSwitch = perms.can("domain:manage")
  const canManage = perms.can("custom_hostname:manage")
  const [adding, setAdding] = useState(false)
  const [instructions, setInstructions] = useState<CustomHostname | null>(null)
  const [removing, setRemoving] = useState<CustomHostname | null>(null)
  const [turningOff, setTurningOff] = useState(false)
  const [tokenOpen, setTokenOpen] = useState(false)
  const [checking, setChecking] = useState(false)
  // A conflict's answer ("This is ours" adopts the custom hostname shown; "Not ours" forgets it here), and the SSL
  // Full exception of one customer domain (remove, or allow again).
  const [resolving, setResolving] = useState<{ h: CustomHostname; decision: "ours" | "not_ours" } | null>(null)
  const [exception, setException] = useState<{ h: CustomHostname; allow: boolean } | null>(null)
  const pending = (list.data?.items ?? []).some((h) => h.state === "pending" || h.state === "deleting")
  usePolling(pending ? listKey(resource.id) : null, 10000)

  const s = settings.data
  const refresh = async () => {
    await Promise.all([invalidate(settingsKey(resource.id)), invalidate(listKey(resource.id))])
  }

  const checkSetup = async () => {
    setChecking(true)
    try {
      await api.post(`${settingsKey(resource.id)}/check`)
      await refresh()
    } catch (caught) {
      notify.error("Couldn’t check the setup", { description: errorMessage(caught) })
    } finally {
      setChecking(false)
    }
  }

  const checkOne = async (h: CustomHostname) => {
    try {
      await api.post(`/custom-hostnames/${h.id}/check`)
      await refresh()
    } catch (caught) {
      notify.error(`Couldn’t check ${h.hostname}`, { description: errorMessage(caught) })
    }
  }

  const columns: Column<CustomHostname>[] = [
    {
      key: "hostname",
      header: "Customer domain",
      sortValue: (row) => row.hostname,
      cell: (row) => (
        <StackedCell
          primary={
            <span className="mono" translate="no">
              {row.hostname}
            </span>
          }
          secondary={hostnameNotes(row).join(" ") || undefined}
        />
      ),
    },
    {
      key: "state",
      header: "Status",
      cell: (row) => (
        <WrappingStatus
          tone={stateTone[row.state] ?? "idle"}
          label={stateLabel[row.state] ?? row.state}
          detail={row.state === "active" ? undefined : [words(row.status), row.ssl_status ? `certificate ${words(row.ssl_status)}` : ""].filter(Boolean).join(" · ")}
          live={row.state === "pending"}
        />
      ),
    },
    {
      key: "actions",
      header: "",
      align: "end" as const,
      width: "3rem",
      cell: (row) => (
        <ActionMenu
          label={`Actions for ${row.hostname}`}
          items={[
            { id: "records", label: "Instructions for the customer…", onSelect: () => setInstructions(row) },
            ...(row.conflict?.cloudflare_id && canSwitch
              ? [{ id: "ours", label: "This is ours…", onSelect: () => setResolving({ h: row, decision: "ours" as const }) }]
              : []),
            ...(row.conflict && canManage
              ? [{ id: "not-ours", label: "Not ours…", onSelect: () => setResolving({ h: row, decision: "not_ours" as const }) }]
              : []),
            ...(row.ssl_exception === "on" && canManage
              ? [{ id: "strict", label: "Check the certificate again…", onSelect: () => setException({ h: row, allow: false }) }]
              : []),
            ...(row.ssl_exception === "declined" && canSwitch
              ? [{ id: "full", label: "Skip the certificate check again…", onSelect: () => setException({ h: row, allow: true }) }]
              : []),
            ...(canManage && row.state !== "deleting"
              ? [
                  { id: "check", label: "Check now", onSelect: () => void checkOne(row) },
                  { id: "remove", label: "Remove…", danger: true, separated: true, onSelect: () => setRemoving(row) },
                ]
              : []),
          ]}
        />
      ),
    },
  ]

  return (
    <Section
      id="customer-domains"
      title="Customer domains"
      description={s?.enabled ? `${s.count} of ${s.max_per_resource} used` : undefined}
      actions={
        s?.enabled ? (
          <span className={styles.inline}>
            <Status tone={setupTone[s.status] ?? "idle"} label={setupLabel[s.status] ?? s.status} />
            {canManage ? (
              <Button size="sm" onClick={() => setAdding(true)} disabledReason={s.count >= s.max_per_resource ? `This app has all ${s.max_per_resource} customer domains it can have.` : null}>
                Add customer domain
              </Button>
            ) : null}
            {canSwitch ? (
              <ActionMenu
                label="Customer domain settings"
                items={[
                  { id: "check", label: checking ? "Checking…" : "Check setup again", onSelect: () => void checkSetup() },
                  ...(canManage ? [{ id: "token", label: "Create a token for the app…", onSelect: () => setTokenOpen(true) }] : []),
                  { id: "off", label: "Turn off…", danger: true, separated: true, onSelect: () => setTurningOff(true) },
                ]}
              />
            ) : null}
          </span>
        ) : undefined
      }
    >
      {settings.error ? (
        <LoadError error={settings.error} onRetry={() => settings.reload()} what="customer domains" />
      ) : !s ? null : !s.enabled && project?.tailscale_only ? (
        <p className={styles.later}>
          <ProjectTailscaleOnly project={project} what="Customers’ own domains go through Cloudflare, so they can’t be used" />
        </p>
      ) : !s.enabled ? (
        <TurnOn settings={s} canSwitch={canSwitch} onDone={refresh} />
      ) : (
        <>
          <p className={styles.later}>
            Customers add a CNAME record pointing to <Copyable value={s.cname_target ?? ""} label="CNAME target" /> at their domain provider. Cloudflare issues their
            HTTPS certificate, and requests reach this app under their domain name.
          </p>
          {s.problems.map((p) => (
            <Notice
              key={`${p.kind}-${p.message}`}
              tone={p.blocking ? "danger" : "warning"}
              title={p.blocking ? "Needed before customer domains work" : "Worth fixing"}
              action={
                p.action_url ? (
                  <a className="link" href={p.action_url} target="_blank" rel="noreferrer">
                    Open in Cloudflare <ExternalLink aria-hidden="true" size={12} />
                  </a>
                ) : undefined
              }
            >
              {sentenceStart(p.message)}
            </Notice>
          ))}
          {list.error ? (
            <LoadError error={list.error} onRetry={() => list.reload()} what="customer domains" />
          ) : (
            <DataTable
              label={`Customer domains of ${resource.name}`}
              columns={columns}
              rows={list.data?.items ?? []}
              rowKey={(row) => row.id}
              loading={list.loading && !list.data}
              empty="No customer domains yet."
            />
          )}
          <p className={styles.tableNote}>
            Your app can add and remove customer domains itself: <span className="mono">POST /api/v1/resources/{resource.id}/custom-hostnames</span>{" "}
            with a token limited to this app{canManage ? " (Create a token for the app, in the menu above)" : ""}.
          </p>
        </>
      )}
      {adding ? (
        <AddDialog
          resourceId={resource.id}
          onClose={() => setAdding(false)}
          onAdded={(h) => {
            setAdding(false)
            setInstructions(h)
            // 202: Cloudflare's answer was unclear; Kubeify finds out in the background.
            if (h.last_error) notify.warning(`Kubeify is still confirming ${h.hostname} with Cloudflare`, { description: h.last_error })
            void refresh()
          }}
        />
      ) : null}
      {instructions ? <InstructionsDialog hostname={instructions} onClose={() => setInstructions(null)} /> : null}
      {removing ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setRemoving(null))}
          title={`Remove ${removing.hostname}?`}
          description="Requests for it stop reaching this app within seconds, and Kubeify removes it from Cloudflare. The customer can then delete their records."
          confirmLabel="Remove customer domain"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/custom-hostnames/${removing.id}`)
            announce(`Removed ${removing.hostname}`)
            setRemoving(null)
            await refresh()
          }}
        />
      ) : null}
      {turningOff ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setTurningOff(false))}
          title="Turn customer domains off?"
          description={`All ${s?.count ?? 0} customer domains stop reaching this app and are removed from Cloudflare. Customers would have to add their records again.`}
          confirmLabel="Turn off"
          tone="danger"
          onConfirm={async () => {
            await api.delete(settingsKey(resource.id))
            announce("Customer domains turned off")
            setTurningOff(false)
            await refresh()
          }}
        />
      ) : null}
      {resolving ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setResolving(null))}
          title={resolving.decision === "ours" ? `Is ${resolving.h.hostname} at Cloudflare this app’s?` : `Forget ${resolving.h.hostname}?`}
          description={
            resolving.decision === "ours"
              ? resolving.h.conflict?.removal
                ? `Kubeify removes the custom hostname Cloudflare has (ID ${resolving.h.conflict?.cloudflare_id ?? ""}) from Cloudflare. Only choose this if this app created it: compare its settings below.`
                : `Kubeify adopts the custom hostname Cloudflare has (ID ${resolving.h.conflict?.cloudflare_id ?? ""}): it routes it to this app, polls it, and removes it from Cloudflare when you remove it here. Only choose this if this app created it: compare its settings below.`
              : "Kubeify forgets it here and never touches the custom hostname at Cloudflare, which stays as it is."
          }
          confirmLabel={resolving.decision === "ours" ? (resolving.h.conflict?.removal ? "This is ours, remove it" : "This is ours") : "Not ours, forget it"}
          tone={resolving.decision === "ours" && !resolving.h.conflict?.removal ? "default" : "danger"}
          onConfirm={async () => {
            const { h, decision } = resolving
            await api.post(`/custom-hostnames/${h.id}/conflict`, decision === "ours" ? { decision, cloudflare_id: h.conflict?.cloudflare_id } : { decision })
            announce(decision === "ours" ? (h.conflict?.removal ? `${h.hostname} is removed at Cloudflare next` : `${h.hostname} adopted`) : `${h.hostname} forgotten`)
            setResolving(null)
            await refresh()
          }}
        >
          {resolving.h.conflict?.candidate ? (
            <dl className={styles.candidate}>
              {(
                [
                  ["Cloudflare ID", resolving.h.conflict.candidate.id],
                  ["Custom origin", resolving.h.conflict.candidate.custom_origin_server],
                  ["Origin SNI", resolving.h.conflict.candidate.custom_origin_sni],
                  ["Certificate validation", resolving.h.conflict.candidate.certificate_validation],
                  ["Minimum TLS", resolving.h.conflict.candidate.min_tls_version],
                  ["Created", resolving.h.conflict.candidate.created_at],
                  ["Status", resolving.h.conflict.candidate.status],
                ] as const
              ).map(([label, value]) => (
                <div key={label}>
                  <dt>{label}</dt>
                  <dd className="mono">{value ?? "—"}</dd>
                </div>
              ))}
            </dl>
          ) : null}
        </ConfirmDialog>
      ) : null}
      {exception ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setException(null))}
          title={exception.allow ? `Skip the certificate check for ${exception.h.hostname}?` : `Check the certificate for ${exception.h.hostname} again?`}
          description={
            exception.allow
              ? "Cloudflare stops checking this app’s certificate for this customer domain only. Traffic stays encrypted."
              : "Cloudflare checks this app’s certificate for this domain again. If Cloudflare still refuses it (its error 526), the customer domain fails until the cause is fixed. Kubeify doesn’t skip the check again by itself."
          }
          confirmLabel={exception.allow ? "Skip the check" : "Check the certificate"}
          tone={exception.allow ? "default" : "danger"}
          onConfirm={async () => {
            const { h, allow } = exception
            if (allow) await api.post(`/custom-hostnames/${h.id}/ssl-exception`)
            else await api.delete(`/custom-hostnames/${h.id}/ssl-exception`)
            setException(null)
            await refresh()
          }}
        />
      ) : null}
      {tokenOpen ? <AppTokenDialog resourceId={resource.id} resourceName={resource.name} onClose={() => setTokenOpen(false)} /> : null}
    </Section>
  )
}

// Off: pick the app's domain customers' CNAMEs point at (one of its domains in a zone of a Cloudflare connection).
function TurnOn({ settings, canSwitch, onDone }: { settings: CustomHostnameSettings; canSwitch: boolean; onDone: () => Promise<void> }) {
  const { resource } = useResource()
  const options = settings.candidates.map((c) => ({
    value: `${c.connection_id}|${c.origin_hostname}`,
    label: `${c.origin_hostname} · ${c.zone_name} (${c.connection_name})${c.custom_hostnames === "unavailable" ? " · Cloudflare for SaaS not enabled yet" : ""}`,
  }))
  const form = useAppForm({
    defaultValues: { choice: options[0]?.value ?? "" },
    onSubmit: async ({ value }) => {
      const [connection_id, origin_hostname] = value.choice.split("|")
      await api.put(`/resources/${resource.id}/custom-hostnames/settings`, { connection_id, origin_hostname })
      announce("Customer domains turned on")
      await onDone()
    },
  })
  const choice = useSelector(form.store, (state) => state.values.choice)
  const busy = useSelector(form.store, (state) => state.isSubmitting)
  const chosen = settings.candidates.find((c) => `${c.connection_id}|${c.origin_hostname}` === choice)
  const intro = "Let your own customers use their domain name for this app. They add a CNAME record, Cloudflare issues the HTTPS certificate, and Kubeify sends the requests here."
  if (!canSwitch) return <p className={styles.later}>{intro} Ask someone who manages this app’s domains to turn it on.</p>
  if (options.length === 0) {
    return (
      <p className={styles.later}>
        {intro} It needs one of this app’s domains (using the whole site, path /) on a domain managed through a Cloudflare connection. Connect Cloudflare in Settings, then add that
        domain above.
      </p>
    )
  }
  return (
    <div className={styles.usage}>
      <p className={styles.later}>{intro}</p>
      <form.AppField name="choice">
        {(field) => <field.Select label="Customers point their CNAME record at" description="Cloudflare sends their traffic to this domain, so its certificate keeps working." options={options} />}
      </form.AppField>
      {chosen?.ip_restricted ? (
        <Notice tone="warning" title="This domain has allowed IP addresses or a request limit">
          {chosen.ip_restriction_warning}
        </Notice>
      ) : null}
      <span className={styles.inline}>
        <Button
          size="sm"
          disabled={!chosen} pending={busy}
          onClick={async () => {
            try {
              await sendForm(form)
            } catch (caught) {
              notify.error("Couldn’t turn customer domains on", { description: errorMessage(caught) })
            }
          }}
        >
          Turn on customer domains
        </Button>
      </span>
    </div>
  )
}

function AddDialog({ resourceId, onClose, onAdded }: { resourceId: string; onClose: () => void; onAdded: (h: CustomHostname) => void }) {
  const form = useAppForm({
    defaultValues: { hostname: "", certificate_validation: "http" },
    onSubmit: async ({ value }) => {
      onAdded(await api.post<CustomHostname>(`/resources/${resourceId}/custom-hostnames`, { hostname: value.hostname.trim(), certificate_validation: value.certificate_validation }))
    },
  })
  const hostname = useSelector(form.store, (state) => state.values.hostname)
  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      title="Add customer domain"
      description="Kubeify creates it at Cloudflare and shows the records to give the customer."
      submitLabel="Add customer domain"
      submitDisabled={!hostname.trim()}
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="hostname">{(field) => <field.Text label="Customer’s domain name" placeholder="store.customer.com" spellCheck={false} autoComplete="off" />}</form.AppField>
      <form.AppField name="certificate_validation">
        {(field) => (
          <field.Select
            label="HTTPS certificate"
            description="“Automatic” needs no extra record, but the name has no certificate for a few minutes after the customer switches the CNAME. A TXT record gets it ready first."
            fallback="http"
            options={[
              { value: "http", label: "Automatic, once the CNAME points here" },
              { value: "txt", label: "TXT record, before the switch" },
            ]}
          />
        )}
      </form.AppField>
    </TaskDialog>
  )
}

// One record to give the customer: what it's for, then its name and value, each labelled and copyable.
function RecordRow({ record }: { record: CustomerRecord }) {
  const valueLabel = record.type === "CNAME" ? "Target" : "Value"
  return (
    <section className={styles.customerRecord} aria-label={`${record.type} record, ${purposeLabel[record.purpose] ?? record.purpose}`}>
      <p className={styles.customerRecordTitle}>
        <span className="mono">{record.type}</span> · {purposeLabel[record.purpose] ?? record.purpose}
        {record.required ? "" : <span className={styles.muted}> · optional</span>}
      </p>
      <dl className={styles.customerRecordFields}>
        <dt>Name</dt>
        <dd>
          <Copyable value={record.name} label={`${record.type} name`} variant="block" />
        </dd>
        <dt>{valueLabel}</dt>
        <dd>
          <Copyable value={record.value} label={`${record.type} ${valueLabel.toLowerCase()}`} variant="block" />
        </dd>
      </dl>
    </section>
  )
}

function InstructionsDialog({ hostname, onClose }: { hostname: CustomHostname; onClose: () => void }) {
  // Validation records can arrive a little after creation: look again while it is pending.
  const h = useApi<CustomHostname>(`/custom-hostnames/${hostname.id}`)
  const current = h.data ?? hostname
  usePolling(current.state === "pending" ? `/custom-hostnames/${hostname.id}` : null, 10000)
  const records = customerRecords(current)
  return (
    <TaskDialog
      open
      size="lg"
      onOpenChange={(open) => (open ? undefined : onClose())}
      title={`Records for ${current.hostname}`}
      description="The customer adds these at their domain provider. The CNAME record sends the traffic. Cloudflare then checks the name and issues the certificate within minutes."
      submitLabel="Done"
      footer={<DialogDone />}
    >
      {records.map((r) => (
        <RecordRow key={`${r.type}-${r.name}-${r.purpose}`} record={r} />
      ))}
      <FormField label="To send the customer">
        <Copyable value={customerInstructions(current)} label="instructions" display="Copy all instructions as text" variant="block" />
      </FormField>
    </TaskDialog>
  )
}

// A token that acts only on this app's customer domains, for the app itself.
function AppTokenDialog({ resourceId, resourceName, onClose }: { resourceId: string; resourceName: string; onClose: () => void }) {
  const reauth = useReauth()
  const [created, setCreated] = useState<CreatedToken | null>(null)
  const form = useAppForm({
    defaultValues: { expires_in_days: "365" },
    onSubmit: async ({ value }) => {
      try {
        const result = await reauth.run((proof) =>
          api.post<CreatedToken>("/me/tokens", {
            name: `${resourceName} customer domains`,
            permissions: ["custom_hostname:manage"],
            resource_id: resourceId,
            expires_in_days: Number(value.expires_in_days),
            ...proof,
          }),
        )
        setCreated(result)
      } catch (caught) {
        // Giving up on confirming it's them isn't a failure: the form stays as it was.
        if (!(caught instanceof ReauthCancelled)) throw caught
      }
    },
  })
  const origin = typeof window === "undefined" ? "" : window.location.origin
  return (
    <>
      <TaskDialog
        open
        onOpenChange={(open) => (open ? undefined : onClose())}
        title={created ? "Token created" : "Create a token for the app"}
        description={
          created ? undefined : `It can only list, add and remove ${resourceName}’s customer domains, nothing else, and never gives more access than you have.`
        }
        submitLabel="Create token"
        footer={created ? <DialogDone /> : undefined}
        onSubmit={() => submitDialog(form, { keepOpen: true })}
      >
        {created ? (
          <>
            <Notice tone="warning" title="Copy it now. You won’t see it again." />
            <Copyable value={created.token} label="token" variant="block" />
            <FormField label="Add a customer domain from the app">
              <Copyable
                variant="block"
                label="example request"
                value={`curl -X POST ${origin}/api/v1/resources/${resourceId}/custom-hostnames \\\n  -H "Authorization: Bearer $KUBEIFY_TOKEN" -H "Content-Type: application/json" \\\n  -d '{"hostname": "store.customer.com"}'`}
              />
            </FormField>
          </>
        ) : (
          <form.AppField name="expires_in_days">
            {(field) => (
              <field.Select
                label="Expires after"
                fallback="365"
                options={[
                  { value: "30", label: "30 days" },
                  { value: "90", label: "90 days" },
                  { value: "365", label: "1 year" },
                ]}
              />
            )}
          </form.AppField>
        )}
      </TaskDialog>
      {reauth.dialog}
    </>
  )
}
