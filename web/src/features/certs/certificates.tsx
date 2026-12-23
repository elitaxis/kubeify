"use client"

import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useState } from "react"
import { certStateLabel, certStateTone } from "@/components/certs/cert-status"
import { KeepDraft } from "@/components/ui/keep-draft"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { SaveBar } from "@/components/ui/save-bar"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, NumberField, Segmented, SelectInput, SwitchField, TextInput, CodeEditor, FilePicker } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { startSave } from "@/components/ui/save-result"
import { notify } from "@/components/ui/toast"
import { WriteOnly } from "@/features/instance/write-only"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { formatDate, formatRelative } from "@/lib/format"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import styles from "./certs.module.css"
import { OrgMiddlewares } from "./middlewares"
import { OrgGeneratedBase } from "./org-generated-base"
import {
  certificatesPath,
  certSourceLabel,
  providersPath,
  type AcmeSettings,
  type CertScope,
  type Certificate,
  type CertificateResult,
  type DnsProvider,
  type ProviderKind,
  type ProviderTestResult,
} from "./types"

const trail = [{ label: "Settings", href: "/settings" as Route }]

export function certificateHref(id: string): Route {
  return `/settings/certificates/${id}` as Route
}

function lines(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean)
}

// ------------------------------------------------------------ certificates

export function CertificateTable({ items, label = "Certificates" }: { items: readonly Certificate[]; label?: string }) {
  return (
    <DataTable<Certificate>
      label={label}
      rows={items}
      rowKey={(row) => row.id}
      rowHref={(row) => certificateHref(row.id)}
      defaultSort={{ key: "name", direction: "ascending" }}
      columns={[
        {
          key: "name",
          header: "Certificate",
          sortValue: (row) => row.name,
          cell: (row) => {
            const names = row.domains.join(", ")
            return <StackedCell primary={row.name} secondary={names === row.name ? undefined : names} hideSecondaryOnNarrow />
          },
        },
        {
          key: "state",
          header: "Status",
          sortValue: (row) => row.state,
          cell: (row) => <Status tone={certStateTone(row.state)} label={row.state === "valid" ? "Valid" : certStateLabel(row.state, row.not_after)} />,
        },
        {
          key: "source",
          header: "Source",
          hideOnNarrow: true,
          cell: (row) => certSourceLabel(row),
        },
        { key: "issuer", header: "Issued by", hideOnNarrow: true, muted: true, cell: (row) => row.issuer ?? "—" },
        {
          key: "expires",
          header: "Expires",
          align: "end",
          muted: true,
          hideOnNarrow: true,
          sortValue: (row) => row.not_after ?? "",
          cell: (row) => (row.not_after ? formatDate(row.not_after) : "—"),
        },
      ]}
    />
  )
}

function OrderDialog({ scope, open, onOpenChange, providers }: { scope: CertScope; open: boolean; onOpenChange: (open: boolean) => void; providers: readonly DnsProvider[] }) {
  const [names, setNames] = useState("")
  const [challenge, setChallenge] = useState("http-01")
  const [provider, setProvider] = useState<string | null>(null)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const wildcard = lines(names).some((name) => name.startsWith("*."))
  const effective = wildcard ? "dns-01" : challenge
  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          setNames("")
          setErrors({})
        }
        onOpenChange(next)
      }}
      title="Order a certificate"
      description="Kubeify gets it from the certificate provider chosen in Kubeify settings and renews it before it expires."
      submitLabel="Order certificate"
      submitDisabled={lines(names).length === 0}
      onSubmit={async () => {
        setErrors({})
        try {
          await api.post<CertificateResult>(certificatesPath(scope), {
            domains: lines(names),
            challenge: effective,
            dns_provider_id: effective === "dns-01" ? provider : null,
          })
          await invalidate(certificatesPath(scope))
          announce("Certificate ordered")
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return { refused: caught }
        }
      }}
    >
      <FormField label="Domain names" description="One per line or separated by commas. A name like *.example.com (every subdomain) is always checked by DNS record." error={errors.domains}>
        <CodeEditor rows={3} value={names} onChange={(event) => setNames(event.target.value)} spellCheck={false} placeholder="shop.example.com" aria-label="Domain names" />
      </FormField>
      <FormField label="How to prove you own them" error={errors.challenge}>
        <Segmented
          aria-label="How to prove you own them"
          value={effective}
          onValueChange={(value) => value && setChallenge(value)}
          options={[
            { value: "http-01", label: "By web request", disabled: wildcard },
            { value: "dns-01", label: "By DNS record" },
          ]}
        />
      </FormField>
      {effective === "dns-01" ? (
        providers.length === 0 ? (
          <Notice tone="warning" title="No DNS provider yet">
            Checking by DNS record needs a DNS provider for the domain. Add one under DNS providers first.
          </Notice>
        ) : (
          <FormField label="DNS provider" description="Leave empty to choose by each name’s domain." error={errors.dns_provider_id}>
            <SelectInput
              aria-label="DNS provider"
              value={provider}
              onValueChange={setProvider}
              placeholder="By domain"
              options={providers.map((p) => ({ value: p.id, label: p.zones.length ? `${p.name} (${p.zones.join(", ")})` : p.name }))}
            />
          </FormField>
        )
      ) : (
        <p className={styles.note}>The names must already be routed to one of your servers and reachable on port 80.</p>
      )}
    </TaskDialog>
  )
}

function PemArea({ label, value, onChange, error, placeholder, autoComplete }: { label: string; value: string; onChange: (value: string) => void; error?: string; placeholder: string; autoComplete?: string }) {
  return (
    <div className={styles.pem}>
      <FormField label={label} error={error}>
        <CodeEditor rows={5} value={value} onChange={(event) => onChange(event.target.value)} spellCheck={false} placeholder={placeholder} autoComplete={autoComplete} />
      </FormField>
      <div>
        <FilePicker label="Or choose a file" accept=".pem,.crt,.key,.cer,application/x-pem-file,text/plain" onText={onChange} />
      </div>
    </div>
  )
}

function UploadDialog({ scope, open, onOpenChange }: { scope: CertScope; open: boolean; onOpenChange: (open: boolean) => void }) {
  const [name, setName] = useState("")
  const [chain, setChain] = useState("")
  const [key, setKey] = useState("")
  const [names, setNames] = useState("")
  const [errors, setErrors] = useState<Record<string, string>>({})
  const reset = () => {
    setName("")
    setChain("")
    setKey("")
    setNames("")
    setErrors({})
  }
  return (
    <TaskDialog
      open={open}
      size="lg"
      onOpenChange={(next) => {
        if (!next) reset()
        onOpenChange(next)
      }}
      title="Upload a certificate"
      description="The key is encrypted and never shown again. Kubeify checks that it matches, the chain of certificates is complete and the certificate is valid now."
      submitLabel="Upload certificate"
      submitDisabled={!name.trim() || !chain.trim() || !key.trim()}
      onSubmit={async () => {
        setErrors({})
        try {
          const result = await api.post<CertificateResult>(`${certificatesPath(scope)}/upload`, { name: name.trim(), chain_pem: chain, key_pem: key, domains: lines(names) })
          setKey("")
          await invalidate(certificatesPath(scope))
          if (result.warnings[0]) notify.warning("Certificate uploaded", { description: result.warnings[0] })
          else announce("Certificate uploaded")
          reset()
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return { refused: caught }
        }
      }}
    >
      <FormField label="Name" error={errors.name}>
        <TextInput value={name} onValueChange={(value: string) => setName(value)} placeholder="Shop certificate" />
      </FormField>
      <PemArea label="Certificate chain" value={chain} onChange={setChain} error={errors.chain_pem} placeholder="-----BEGIN CERTIFICATE-----" />
      <PemArea label="Private key" value={key} onChange={setKey} error={errors.key_pem} placeholder="-----BEGIN PRIVATE KEY-----" autoComplete="off" />
      <FormField label="Serve for" description="The names it should serve. Leave empty to use every name it covers." error={errors.domains}>
        <TextInput mono value={names} onValueChange={(value: string) => setNames(value)} placeholder="shop.example.com, www.shop.example.com" spellCheck={false} />
      </FormField>
    </TaskDialog>
  )
}

type CertDialog = "order" | "upload" | null

function CertificatesBlock({
  scope,
  canManage,
  providers,
  dialog,
  setDialog,
}: {
  scope: CertScope
  canManage: boolean
  providers: readonly DnsProvider[]
  dialog: CertDialog
  setDialog: (dialog: CertDialog) => void
}) {
  const list = useApi<{ items: Certificate[] }>(certificatesPath(scope))
  const items = list.data?.items ?? []
  // Orders finish within a minute or two: follow them while any is in flight.
  usePolling(items.some((c) => c.state === "pending" || c.state === "issuing") ? certificatesPath(scope) : null, 3000)
  return (
    <>
      {list.error && !list.data ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="certificates" />
      ) : !list.data ? (
        <SkeletonLines lines={3} label="Loading certificates…" />
      ) : items.length === 0 ? (
        <EmptyState
          id={`certs-empty-${scope.kind}`}
          label="No certificates"
          action={canManage ? { label: "Order certificate", onAction: () => setDialog("order") } : { label: "Order certificate", unavailableReason: scope.kind === "org" ? "Ask an organization admin to order one." : "Ask a Kubeify admin to order one." }}
        >
          {scope.kind === "org"
            ? "No certificates yet. Names routed to your servers get one automatically. Order one here for a certificate that covers every subdomain (*.example.com)"
            : "No certificates of its own yet. The dashboard address gets one automatically. Order one here for a certificate every organization can use"}
          {canManage ? (
            <>
              , or{" "}
              <button type="button" className={styles.linkButton} onClick={() => setDialog("upload")}>
                upload your own
              </button>
            </>
          ) : null}
          .
        </EmptyState>
      ) : (
        <CertificateTable items={items} />
      )}
      {canManage ? (
        <>
          <OrderDialog scope={scope} providers={providers} open={dialog === "order"} onOpenChange={(open) => setDialog(open ? "order" : null)} />
          <UploadDialog scope={scope} open={dialog === "upload"} onOpenChange={(open) => setDialog(open ? "upload" : null)} />
        </>
      ) : null}
    </>
  )
}

// ----------------------------------------------------------- DNS providers

function providerTestLabel(p: DnsProvider): { tone: "success" | "danger" | "idle"; label: string } {
  if (p.last_test_ok === true) return { tone: "success", label: `Working, tested ${formatRelative(p.last_test_at)}` }
  if (p.last_test_ok === false) return { tone: "danger", label: "Last test failed" }
  return { tone: "idle", label: "Not tested" }
}

function cloudflareSettingsHref(scope: CertScope): Route {
  return (scope.kind === "org" ? "/settings/cloudflare" : "/settings/instance/cloudflare") as Route
}

function ProviderDialog({
  scope,
  kinds,
  provider,
  open,
  onOpenChange,
}: {
  scope: CertScope
  kinds: readonly ProviderKind[]
  provider: DnsProvider | null
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const editing = provider !== null
  // Cloudflare is a Cloudflare connection now (Settings → Cloudflare); the kind stays in the API for old clients.
  const offered = kinds.filter((k) => k.kind !== "cloudflare")
  const [kind, setKind] = useState<string>(provider?.kind ?? offered[0]?.kind ?? "route53")
  const [name, setName] = useState(provider?.name ?? "")
  const [zones, setZones] = useState(provider?.zones.join(", ") ?? "")
  const [values, setValues] = useState<Record<string, string>>(() => {
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries((provider?.config ?? {}) as Record<string, unknown>)) out[k] = String(v)
    return out
  })
  const [replacing, setReplacing] = useState(!editing)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const spec = kinds.find((k) => k.kind === kind)
  const fields = spec?.fields ?? []
  return (
    <TaskDialog
      open={open}
      onOpenChange={onOpenChange}
      title={editing ? `Edit ${provider.name}` : "Add a DNS provider"}
      description="Kubeify adds a TXT record to prove you own a domain, waits until it is visible everywhere, then removes it."
      submitLabel={editing ? "Save" : "Add provider"}
      submitDisabled={!name.trim()}
      onSubmit={async () => {
        setErrors({})
        const config: Record<string, string> = {}
        const credentials: Record<string, string> = {}
        for (const f of fields) {
          const v = (values[f.key] ?? "").trim()
          if (!v) continue
          if (f.section === "config") config[f.key] = v
          else credentials[f.key] = v
        }
        try {
          if (editing) {
            await api.patch(`/dns-providers/${provider.id}`, { name: name.trim(), zones: lines(zones), config, credentials: replacing ? credentials : undefined })
          } else {
            await api.post(providersPath(scope), { name: name.trim(), kind, zones: lines(zones), config, credentials })
          }
          await invalidate(providersPath(scope))
          if (editing) await invalidate(`/dns-providers/${provider.id}`)
          announce(editing ? "DNS provider saved" : "DNS provider added")
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return { refused: caught }
        }
      }}
    >
      {!editing ? (
        <FormField label="Provider" error={errors.kind}>
          <SelectInput aria-label="Provider" value={kind} onValueChange={(value) => setKind(value ?? "route53")} options={offered.map((k) => ({ value: k.kind, label: k.label }))} />
        </FormField>
      ) : null}
      {!editing ? (
        <p className={styles.note}>
          Using Cloudflare?{" "}
          <Link className="link" href={cloudflareSettingsHref(scope)}>
            Connect it in Cloudflare settings
          </Link>{" "}
          instead: one token, checked right away, with its zones found for you.
        </p>
      ) : null}
      <FormField label="Name" error={errors.name}>
        <TextInput value={name} onValueChange={(value: string) => setName(value)} placeholder="Cloudflare (example.com)" />
      </FormField>
      <FormField label="Zones" description="The domains this provider manages, like example.com. Kubeify picks the provider by domain." error={errors.zones}>
        <TextInput mono value={zones} onValueChange={(value: string) => setZones(value)} placeholder="example.com" spellCheck={false} />
      </FormField>
      {fields
        .filter((f) => f.section === "config")
        .map((f) => (
          <FormField key={f.key} label={f.required ? f.label : `${f.label} (optional)`} description={f.help || undefined} error={errors.config}>
            <TextInput mono value={values[f.key] ?? ""} onValueChange={(value: string) => setValues((v) => ({ ...v, [f.key]: value }))} spellCheck={false} />
          </FormField>
        ))}
      <WriteOnly label="Credentials" isSet={editing} editing={replacing} onEdit={() => setReplacing(true)}>
        {fields
          .filter((f) => f.section === "credentials")
          .map((f) => (
            <FormField key={f.key} label={f.required ? f.label : `${f.label} (optional)`} description={f.help || undefined} error={errors.credentials}>
              <TextInput type="password" autoComplete="new-password" value={values[f.key] ?? ""} onValueChange={(value: string) => setValues((v) => ({ ...v, [f.key]: value }))} />
            </FormField>
          ))}
      </WriteOnly>
      {errors.config || errors.credentials ? null : <p className={styles.note}>Credentials are encrypted and never shown again.</p>}
    </TaskDialog>
  )
}

function ProvidersBlock({ scope, canManage, list, onAdd }: { scope: CertScope; canManage: boolean; list: ReturnType<typeof useApi<{ items: DnsProvider[] }>>; onAdd: () => void }) {
  const kinds = useApi<{ items: ProviderKind[] }>(canManage ? "/dns-providers/kinds" : null)
  const [editing, setEditing] = useState<DnsProvider | null>(null)
  const [deleting, setDeleting] = useState<DnsProvider | null>(null)
  const [testing, setTesting] = useState<string | null>(null)
  const router = useRouter()
  const items = list.data?.items ?? []
  const test = async (p: DnsProvider) => {
    setTesting(p.id)
    const run = api.post<ProviderTestResult>(`/dns-providers/${p.id}/test`)
    notify.promise(run, {
      loading: `Testing ${p.name}…`,
      success: (r) => (r.ok ? { title: `${p.name} works`, description: r.message } : { title: `${p.name} failed the test`, description: r.message, type: "error" }),
      error: (caught) => ({ title: "Couldn’t test the provider", description: errorMessage(caught) }),
    })
    try {
      await run
      await invalidate(providersPath(scope))
    } catch {
      // Said by the toast.
    } finally {
      setTesting(null)
    }
  }
  return (
    <>
      {list.error && !list.data ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="DNS providers" />
      ) : !list.data ? (
        <SkeletonLines lines={2} label="Loading DNS providers…" />
      ) : items.length === 0 ? (
        <EmptyState id={`dns-empty-${scope.kind}`} label="No DNS providers" action={canManage ? { label: "Add DNS provider", onAction: onAdd, secondary: true } : { label: "Add DNS provider", secondary: true, unavailableReason: "Ask an organization admin to add one." }}>
          {scope.kind === "org" ? "No DNS providers yet. A certificate for every subdomain needs one:" : "No DNS providers yet. Kubeify’s own certificates for every subdomain need one:"} a Cloudflare connection, Amazon Route 53 or an RFC 2136 server.
        </EmptyState>
      ) : (
        <DataTable<DnsProvider>
          label="DNS providers"
          rows={items}
          rowKey={(row) => row.id}
          columns={[
            { key: "name", header: "Provider", cell: (row) => <StackedCell primary={row.name} secondary={row.zones.join(", ") || "Any zone"} /> },
            {
              key: "kind",
              header: "Type",
              hideOnNarrow: true,
              muted: true,
              cell: (row) => (row.cloudflare_connection_id ? "Cloudflare connection" : (kinds.data?.items.find((k) => k.kind === row.kind)?.label ?? row.kind)),
            },
            {
              key: "test",
              header: "Status",
              cell: (row) => {
                const s = providerTestLabel(row)
                return testing === row.id ? <Status tone="progress" label="Testing…" /> : <Status tone={s.tone} label={s.label} />
              },
            },
            {
              key: "actions",
              header: "",
              align: "end",
              cell: (row) =>
                canManage && row.cloudflare_connection_id ? (
                  <ActionMenu
                    label={`Actions for ${row.name}`}
                    items={[
                      { id: "test", label: "Test connection", onSelect: () => void test(row) },
                      { id: "open", label: "Manage in Cloudflare settings", onSelect: () => router.push(cloudflareSettingsHref(scope)) },
                    ]}
                  />
                ) : canManage ? (
                  <ActionMenu
                    label={`Actions for ${row.name}`}
                    items={[
                      { id: "test", label: "Test connection", onSelect: () => void test(row) },
                      { id: "edit", label: "Edit", onSelect: () => setEditing(row) },
                      { id: "delete", label: "Delete", danger: true, separated: true, onSelect: () => setDeleting(row) },
                    ]}
                  />
                ) : null,
            },
          ]}
        />
      )}
      {editing && kinds.data ? (
        <ProviderDialog key={editing.id} scope={scope} kinds={kinds.data.items} provider={editing} open onOpenChange={(open) => !open && setEditing(null)} />
      ) : null}
      {deleting ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => !open && setDeleting(null)}
          resourceName={deleting.name}
          resourceKind="DNS provider"
          actionLabel="Delete provider"
          consequences={["Its credentials are erased.", "Certificates for every subdomain that used it fail to renew until another DNS provider manages the domain."]}
          onConfirm={async () => {
            await api.delete(`/dns-providers/${deleting.id}`, { confirm: deleting.name })
            await invalidate(providersPath(scope))
            setDeleting(null)
          }}
        />
      ) : null}
    </>
  )
}

function ProvidersSection({ scope, canManage, list }: { scope: CertScope; canManage: boolean; list: ReturnType<typeof useApi<{ items: DnsProvider[] }>> }) {
  const [adding, setAdding] = useState(false)
  const kinds = useApi<{ items: ProviderKind[] }>(canManage ? "/dns-providers/kinds" : null)
  return (
    <Section
      id={`dns-providers-${scope.kind}`}
      title="DNS providers"
      description={scope.kind === "org" ? "Let Kubeify add the DNS record that proves you own a domain, as a certificate for every subdomain (*.example.com) needs." : "Used for Kubeify’s own certificates. Each organization adds its own."}
      actions={
        canManage && (list.data?.items.length ?? 0) > 0 ? (
          <Button size="sm" onClick={() => setAdding(true)}>
            Add DNS provider
          </Button>
        ) : undefined
      }
    >
      <ProvidersBlock scope={scope} canManage={canManage} list={list} onAdd={() => setAdding(true)} />
      {adding && kinds.data ? <ProviderDialog scope={scope} kinds={kinds.data.items} provider={null} open onOpenChange={(open) => setAdding(open)} /> : null}
    </Section>
  )
}

// ------------------------------------------------------------------ screens

export function OrgCertificatesScreen() {
  const { org } = useWorkspace()
  const perms = usePermissions({ orgId: org?.id })
  const canManage = perms.can("domain:manage")
  const canProviders = perms.can("provider:manage")
  const scope: CertScope | null = org ? { kind: "org", orgId: org.id } : null
  const providers = useApi<{ items: DnsProvider[] }>(scope && canProviders ? providersPath(scope) : null)
  const [dialog, setDialog] = useState<CertDialog>(null)
  const certs = useApi<{ items: Certificate[] }>(scope ? certificatesPath(scope) : null)
  const hasCerts = (certs.data?.items.length ?? 0) > 0
  return (
    <>
      <PageHeader
        title="Domains and certificates"
        trail={trail}
        actions={
          canManage && hasCerts ? (
            <>
              <Button onClick={() => setDialog("upload")}>Upload certificate</Button>
              <Button variant="primary" onClick={() => setDialog("order")}>
                Order certificate
              </Button>
            </>
          ) : undefined
        }
      />
      <SettingsBody>
        {scope ? (
          <div className={styles.page}>
            <Section id="certificates" title="Certificates" description="HTTPS certificates for your domains.">
              <CertificatesBlock scope={scope} canManage={canManage} providers={providers.data?.items ?? []} dialog={dialog} setDialog={setDialog} />
            </Section>
            {canProviders ? <ProvidersSection scope={scope} canManage={canProviders} list={providers} /> : null}
            {org ? <OrgGeneratedBase orgId={org.id} canEdit={perms.can("settings:manage")} /> : null}
            {org ? <OrgMiddlewares orgId={org.id} canManage={canManage} /> : null}
          </div>
        ) : (
          <SkeletonLines lines={4} label="Loading…" />
        )}
      </SettingsBody>
    </>
  )
}

const KEY_TYPES = [
  { value: "ecdsa_p256", label: "ECDSA P-256" },
  { value: "ecdsa_p384", label: "ECDSA P-384" },
  { value: "rsa2048", label: "RSA 2048" },
  { value: "rsa3072", label: "RSA 3072" },
  { value: "rsa4096", label: "RSA 4096" },
]

function AcmeSettingsForm({ settings }: { settings: AcmeSettings }) {
  const [directory, setDirectory] = useState(settings.directory_url)
  const [contact, setContact] = useState(settings.contact_email ?? "")
  const [kid, setKid] = useState(settings.eab_kid ?? "")
  const [hmac, setHmac] = useState("")
  const [replacingHmac, setReplacingHmac] = useState(!settings.eab_hmac_key_set)
  const [keyType, setKeyType] = useState(settings.key_type)
  const [renew, setRenew] = useState(String(settings.renew_before_days))
  const [auto, setAuto] = useState(settings.auto_issue)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState(false)
  const preset = settings.presets.find((p) => p.url === directory)
  const dirty =
    directory !== settings.directory_url ||
    contact !== (settings.contact_email ?? "") ||
    kid !== (settings.eab_kid ?? "") ||
    replacingHmac !== !settings.eab_hmac_key_set ||
    hmac !== "" ||
    keyType !== settings.key_type ||
    renew !== String(settings.renew_before_days) ||
    auto !== settings.auto_issue
  return (
    <form
      className={styles.form}
      onSubmit={async (event) => {
        event.preventDefault()
        setErrors({})
        const attempt = startSave(event)
        setSaving(true)
        try {
          await api.put<AcmeSettings>("/instance/acme", {
            directory_url: directory.trim(),
            contact_email: contact.trim() || null,
            eab_kid: kid.trim() || null,
            eab_hmac_key: replacingHmac ? hmac.trim() : undefined,
            key_type: keyType,
            renew_before_days: Number(renew),
            auto_issue: auto,
          })
          if (replacingHmac && hmac.trim()) setReplacingHmac(false)
          setHmac("")
          await invalidate("/instance/acme")
          attempt.saved()
        } catch (caught) {
          const byField = fieldErrors(caught)
          attempt.failed(errorMessage(caught), byField)
          setErrors(byField)
        } finally {
          setSaving(false)
        }
      }}
    >
      <FormField label="Provider" description={preset ? undefined : "A custom provider: enter its ACME directory address below."}>
        <SelectInput
          aria-label="Provider"
          value={preset?.url ?? null}
          placeholder="Custom"
          onValueChange={(value) => value && setDirectory(value)}
          options={settings.presets.map((p) => ({ value: p.url, label: p.name }))}
        />
      </FormField>
      <FormField label="ACME directory URL" error={errors.directory_url}>
        <TextInput mono value={directory} onValueChange={(value: string) => setDirectory(value)} spellCheck={false} />
      </FormField>
      <FormField label="Contact email" description="The certificate provider writes here about problems with your certificates." error={errors.contact_email}>
        <TextInput type="email" value={contact} onValueChange={(value: string) => setContact(value)} />
      </FormField>
      {preset?.eab || settings.eab_kid ? (
        <>
          <FormField label="Provider account ID (EAB key ID)" description="From your certificate provider’s dashboard." error={errors.eab_kid}>
            <TextInput mono value={kid} onValueChange={(value: string) => setKid(value)} spellCheck={false} />
          </FormField>
          <WriteOnly label="Provider account key (EAB HMAC key)" isSet={settings.eab_hmac_key_set} editing={replacingHmac} onEdit={() => setReplacingHmac(true)}>
            <FormField label="Provider account key (EAB HMAC key)" error={errors.eab_hmac_key}>
              <TextInput type="password" autoComplete="new-password" value={hmac} onValueChange={(value: string) => setHmac(value)} />
            </FormField>
          </WriteOnly>
        </>
      ) : null}
      <FormField label="Key type" description="Used for new certificates. Every certificate gets a fresh key." error={errors.key_type}>
        <SelectInput aria-label="Key type" value={keyType} onValueChange={(value) => value && setKeyType(value)} options={KEY_TYPES} />
      </FormField>
      <FormField label="Renew this many days before expiry" description="Short-lived certificates renew at half their lifetime." error={errors.renew_before_days}>
        <NumberField unit="days" value={renew === "" ? null : Number(renew)} onValueChange={(value: number | null) => setRenew(value === null ? "" : String(value))} min={1} format={{ useGrouping: false }} />
      </FormField>
      <SwitchField label="Get certificates automatically" description="Each domain routed to a server gets one." checked={auto} onCheckedChange={(checked: boolean) => setAuto(checked)} />
      <SaveBar dirty={dirty} pending={saving} primary />
      {settings.account_url ? (
        <div className={styles.account}>
          <p className={styles.note}>
            Registered with the provider as <span className="mono">{settings.account_url}</span>
          </p>
          <DestructiveConfirm
            triggerSize="sm"
            resourceName={directoryHost(settings.directory_url)}
            resourceKind="provider account"
            actionLabel="Forget account"
            confirmLabel="Type the directory’s host name to confirm"
            description="For a leaked account key or a contact problem. Kubeify keeps no copy:"
            consequences={[
              "The next order registers a new account with a new key and the current contact email.",
              "The old account stays registered at the certificate provider, unused.",
              "Issued certificates keep working and renew under the new account.",
            ]}
            onConfirm={async () => {
              await api.post("/instance/acme/account/forget", { confirm: directoryHost(settings.directory_url) })
              await invalidate("/instance/acme")
              notify.success("Provider account forgotten", { description: "The next order registers a new one." })
            }}
          />
        </div>
      ) : null}
    </form>
  )
}

function directoryHost(url: string): string {
  try {
    return new URL(url).hostname
  } catch {
    return url
  }
}

export function InstanceCertificatesScreen() {
  const acme = useApi<AcmeSettings>("/instance/acme")
  const scope: CertScope = { kind: "instance" }
  const providers = useApi<{ items: DnsProvider[] }>(providersPath(scope))
  const [dialog, setDialog] = useState<CertDialog>(null)
  const certs = useApi<{ items: Certificate[] }>(certificatesPath(scope))
  const hasCerts = (certs.data?.items.length ?? 0) > 0
  return (
    <>
      <PageHeader title="Certificates" trail={trail} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <div className={styles.page}>
            <Section id="acme" title="Certificate provider" description="Where HTTPS certificates come from, like Let’s Encrypt." layout="aside">
              {acme.error && !acme.data ? (
                <LoadError error={acme.error} onRetry={() => acme.reload()} what="the certificate provider settings" />
              ) : acme.data ? (
                <KeepDraft version={acme.data.directory_url + String(acme.data.saved)}><AcmeSettingsForm settings={acme.data} /></KeepDraft>
              ) : (
                <SkeletonLines lines={4} label="Loading the certificate provider settings…" />
              )}
            </Section>
            <Section
              id="instance-certificates"
              title="Kubeify certificates"
              description="The dashboard address and any certificate every organization can use. Organizations keep their own under Domains and certificates."
              actions={
                hasCerts ? (
                  <span className={styles.actions}>
                    <Button size="sm" onClick={() => setDialog("upload")}>
                      Upload certificate
                    </Button>
                    <Button size="sm" onClick={() => setDialog("order")}>
                      Order certificate
                    </Button>
                  </span>
                ) : undefined
              }
            >
              <CertificatesBlock scope={scope} canManage providers={providers.data?.items ?? []} dialog={dialog} setDialog={setDialog} />
            </Section>
            <ProvidersSection scope={scope} canManage list={providers} />
          </div>
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}
