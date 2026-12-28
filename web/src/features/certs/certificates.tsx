import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useState, type ReactNode } from "react"
import { saveForm, submitDialog, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { certStateLabel, certStateTone } from "@/components/certs/cert-status"
import { KeepDraft } from "@/components/ui/keep-draft"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { SaveBar } from "@/components/ui/save-bar"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, Segmented, SelectInput, TextInput, FilePicker } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { WriteOnly } from "@/features/instance/write-only"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { formatDate, formatRelative } from "@/lib/format"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import { linkTo, type AppLink } from "@/lib/links"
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

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]

export function certificateLink(id: string): AppLink {
  return linkTo({ to: "/settings/certificates/$certificateId", params: { certificateId: id } })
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
      rowLink={(row) => certificateLink(row.id)}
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

// Only a DNS record proves every subdomain.
const hasWildcard = (domains: string) => lines(domains).some((name) => name.startsWith("*."))
const challengeFor = ({ domains, challenge }: { domains: string; challenge: string }) => (hasWildcard(domains) ? "dns-01" : challenge)

function OrderDialog({ scope, open, onOpenChange, providers }: { scope: CertScope; open: boolean; onOpenChange: (open: boolean) => void; providers: readonly DnsProvider[] }) {
  const form = useAppForm({
    defaultValues: { domains: "", challenge: "http-01", dns_provider_id: "" },
    onSubmit: async ({ value }) => {
      const challenge = challengeFor(value)
      await api.post<CertificateResult>(certificatesPath(scope), {
        domains: lines(value.domains),
        challenge,
        dns_provider_id: challenge === "dns-01" ? value.dns_provider_id || null : null,
      })
      await invalidate(certificatesPath(scope))
      announce("Certificate ordered")
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const effective = challengeFor(values)
  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) form.reset({ ...form.state.values, domains: "" }, { keepDefaultValues: true })
        onOpenChange(next)
      }}
      title="Order a certificate"
      description="Kubeify gets it from the certificate provider chosen in Kubeify settings and renews it before it expires."
      submitLabel="Order certificate"
      submitDisabled={lines(values.domains).length === 0}
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="domains">
        {(field) => (
          <field.Code
            label="Domain names"
            description="One per line or separated by commas. A name like *.example.com (every subdomain) is always checked by DNS record."
            rows={3}
            spellCheck={false}
            placeholder="shop.example.com"
            aria-label="Domain names"
          />
        )}
      </form.AppField>
      <form.AppField name="challenge">
        {(field) => (
          <field.Box label="How to prove you own them">
            <Segmented
              aria-label="How to prove you own them"
              value={effective}
              onValueChange={(value) => value && field.handleChange(String(value))}
              options={[
                { value: "http-01", label: "By web request", disabled: hasWildcard(values.domains) },
                { value: "dns-01", label: "By DNS record" },
              ]}
            />
          </field.Box>
        )}
      </form.AppField>
      {effective === "dns-01" ? (
        providers.length === 0 ? (
          <Notice tone="warning" title="No DNS provider yet">
            Checking by DNS record needs a DNS provider for the domain. Add one under DNS providers first.
          </Notice>
        ) : (
          <form.AppField name="dns_provider_id">
            {(field) => (
              <field.Select
                label="DNS provider"
                description="Leave empty to choose by each name’s domain."
                aria-label="DNS provider"
                placeholder="By domain"
                options={providers.map((p) => ({ value: p.id, label: p.zones.length ? `${p.name} (${p.zones.join(", ")})` : p.name }))}
              />
            )}
          </form.AppField>
        )
      ) : (
        <p className={styles.note}>The names must already be routed to one of your servers and reachable on port 80.</p>
      )}
    </TaskDialog>
  )
}

function PemArea({ onText, children }: { onText: (text: string) => void; children: ReactNode }) {
  return (
    <div className={styles.pem}>
      {children}
      <div>
        <FilePicker label="Or choose a file" accept=".pem,.crt,.key,.cer,application/x-pem-file,text/plain" onText={onText} />
      </div>
    </div>
  )
}

function UploadDialog({ scope, open, onOpenChange }: { scope: CertScope; open: boolean; onOpenChange: (open: boolean) => void }) {
  const form = useAppForm({
    defaultValues: { name: "", chain_pem: "", key_pem: "", domains: "" },
    onSubmit: async ({ value }) => {
      const result = await api.post<CertificateResult>(`${certificatesPath(scope)}/upload`, { name: value.name.trim(), chain_pem: value.chain_pem, key_pem: value.key_pem, domains: lines(value.domains) })
      form.setFieldValue("key_pem", "")
      await invalidate(certificatesPath(scope))
      if (result.warnings[0]) notify.warning("Certificate uploaded", { description: result.warnings[0] })
      else announce("Certificate uploaded")
      form.reset()
    },
  })
  const complete = useSelector(form.store, ({ values }) => [values.name, values.chain_pem, values.key_pem].every((value) => value.trim() !== ""))
  return (
    <TaskDialog
      open={open}
      size="lg"
      onOpenChange={(next) => {
        if (!next) form.reset()
        onOpenChange(next)
      }}
      title="Upload a certificate"
      description="The key is encrypted and never shown again. Kubeify checks that it matches, the chain of certificates is complete and the certificate is valid now."
      submitLabel="Upload certificate"
      submitDisabled={!complete}
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="name">{(field) => <field.Text label="Name" placeholder="Shop certificate" />}</form.AppField>
      <form.AppField name="chain_pem">
        {(field) => (
          <PemArea onText={(text) => field.handleChange(text)}>
            <field.Code label="Certificate chain" rows={5} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" />
          </PemArea>
        )}
      </form.AppField>
      <form.AppField name="key_pem">
        {(field) => (
          <PemArea onText={(text) => field.handleChange(text)}>
            <field.Code label="Private key" rows={5} spellCheck={false} placeholder="-----BEGIN PRIVATE KEY-----" autoComplete="off" />
          </PemArea>
        )}
      </form.AppField>
      <form.AppField name="domains">
        {(field) => (
          <field.Text label="Serve for" description="The names it should serve. Leave empty to use every name it covers." mono placeholder="shop.example.com, www.shop.example.com" spellCheck={false} />
        )}
      </form.AppField>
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

function cloudflareSettingsLink(scope: CertScope): AppLink {
  return scope.kind === "org" ? { to: "/settings/cloudflare" } : { to: "/settings/instance/cloudflare" }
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
  const [replacing, setReplacing] = useState(!editing)
  const [defaultValues] = useState(() => ({
    kind: (provider?.kind ?? offered[0]?.kind ?? "route53") as string,
    name: provider?.name ?? "",
    zones: provider?.zones.join(", ") ?? "",
    config: Object.fromEntries(Object.entries((provider?.config ?? {}) as Record<string, unknown>).map(([key, value]) => [key, String(value)])) as Record<string, string>,
    credentials: {} as Record<string, string>,
  }))
  const fieldsOf = (kind: string, section: string) => (kinds.find((k) => k.kind === kind)?.fields ?? []).filter((f) => (f.section === "config" ? "config" : "credentials") === section)
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      // What the provider's type asks for, without the fields left empty.
      const filled = (section: "config" | "credentials") =>
        Object.fromEntries(fieldsOf(value.kind, section).flatMap((f) => ((value[section][f.key] ?? "").trim() ? [[f.key, value[section][f.key]!.trim()]] : [])))
      const common = { name: value.name.trim(), zones: lines(value.zones), config: filled("config") }
      if (editing) await api.patch(`/dns-providers/${provider.id}`, { ...common, credentials: replacing ? filled("credentials") : undefined })
      else await api.post(providersPath(scope), { ...common, kind: value.kind, credentials: filled("credentials") })
      await invalidate(providersPath(scope))
      if (editing) await invalidate(`/dns-providers/${provider.id}`)
      announce(editing ? "DNS provider saved" : "DNS provider added")
    },
  })
  const { kind, name } = useSelector(form.store, (state) => state.values)
  const refused = useSelector(form.store, ({ fieldMeta }) => Boolean(fieldMeta.config?.errors.length || fieldMeta.credentials?.errors.length))
  return (
    <TaskDialog
      open={open}
      onOpenChange={onOpenChange}
      title={editing ? `Edit ${provider.name}` : "Add a DNS provider"}
      description="Kubeify adds a TXT record to prove you own a domain, waits until it is visible everywhere, then removes it."
      submitLabel={editing ? "Save" : "Add provider"}
      submitDisabled={!name.trim()}
      onSubmit={() => submitDialog(form)}
    >
      {!editing ? (
        <form.AppField name="kind">
          {(field) => <field.Select label="Provider" aria-label="Provider" fallback="route53" options={offered.map((k) => ({ value: k.kind, label: k.label }))} />}
        </form.AppField>
      ) : null}
      {!editing ? (
        <p className={styles.note}>
          Using Cloudflare?{" "}
          <Link className="link" {...cloudflareSettingsLink(scope)}>
            Connect it in Cloudflare settings
          </Link>{" "}
          instead: one token, checked right away, with its zones found for you.
        </p>
      ) : null}
      <form.AppField name="name">{(field) => <field.Text label="Name" placeholder="Cloudflare (example.com)" />}</form.AppField>
      <form.AppField name="zones">
        {(field) => <field.Text label="Zones" description="The domains this provider manages, like example.com. Kubeify picks the provider by domain." mono placeholder="example.com" spellCheck={false} />}
      </form.AppField>
      <form.AppField name="config">
        {(field) =>
          fieldsOf(kind, "config").map((f) => (
            <field.Box key={f.key} label={f.required ? f.label : `${f.label} (optional)`} description={f.help || undefined}>
              <TextInput mono value={field.state.value[f.key] ?? ""} onValueChange={(value: string) => field.handleChange((current) => ({ ...current, [f.key]: value }))} spellCheck={false} />
            </field.Box>
          ))
        }
      </form.AppField>
      <WriteOnly label="Credentials" isSet={editing} editing={replacing} onEdit={() => setReplacing(true)}>
        <form.AppField name="credentials">
          {(field) =>
            fieldsOf(kind, "credentials").map((f) => (
              <field.Box key={f.key} label={f.required ? f.label : `${f.label} (optional)`} description={f.help || undefined}>
                <TextInput type="password" autoComplete="new-password" value={field.state.value[f.key] ?? ""} onValueChange={(value: string) => field.handleChange((current) => ({ ...current, [f.key]: value }))} />
              </field.Box>
            ))
          }
        </form.AppField>
      </WriteOnly>
      {refused ? null : <p className={styles.note}>Credentials are encrypted and never shown again.</p>}
    </TaskDialog>
  )
}

function ProvidersBlock({ scope, canManage, list, onAdd }: { scope: CertScope; canManage: boolean; list: ReturnType<typeof useApi<{ items: DnsProvider[] }>>; onAdd: () => void }) {
  const kinds = useApi<{ items: ProviderKind[] }>(canManage ? "/dns-providers/kinds" : null)
  const [editing, setEditing] = useState<DnsProvider | null>(null)
  const [deleting, setDeleting] = useState<DnsProvider | null>(null)
  const [testing, setTesting] = useState<string | null>(null)
  const navigate = useNavigate()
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
                      { id: "open", label: "Manage in Cloudflare settings", onSelect: () => navigate(cloudflareSettingsLink(scope)) },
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
  const saved = {
    directory_url: settings.directory_url,
    contact_email: settings.contact_email ?? "",
    eab_kid: settings.eab_kid ?? "",
    eab_hmac_key: "",
    key_type: settings.key_type as string,
    renew_before_days: settings.renew_before_days as number | null,
    auto_issue: settings.auto_issue,
  }
  const [replacingHmac, setReplacingHmac] = useState(!settings.eab_hmac_key_set)
  const form = useAppForm({
    defaultValues: saved,
    onSubmit: async ({ value }) => {
      await api.put<AcmeSettings>("/instance/acme", {
        directory_url: value.directory_url.trim(),
        contact_email: value.contact_email.trim() || null,
        eab_kid: value.eab_kid.trim() || null,
        eab_hmac_key: replacingHmac ? value.eab_hmac_key.trim() : undefined,
        key_type: value.key_type,
        renew_before_days: value.renew_before_days ?? 0,
        auto_issue: value.auto_issue,
      })
      if (replacingHmac && value.eab_hmac_key.trim()) setReplacingHmac(false)
      form.setFieldValue("eab_hmac_key", "")
      await invalidate("/instance/acme")
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const preset = settings.presets.find((p) => p.url === values.directory_url)
  const dirty = replacingHmac !== !settings.eab_hmac_key_set || JSON.stringify(values) !== JSON.stringify(saved)
  return (
    <form className={styles.form} onSubmit={saveForm(form)}>
      <FormField label="Provider" description={preset ? undefined : "A custom provider: enter its ACME directory address below."}>
        <SelectInput
          aria-label="Provider"
          value={preset?.url ?? null}
          placeholder="Custom"
          onValueChange={(value) => value && form.setFieldValue("directory_url", value)}
          options={settings.presets.map((p) => ({ value: p.url, label: p.name }))}
        />
      </FormField>
      <form.AppField name="directory_url">{(field) => <field.Text label="ACME directory URL" mono spellCheck={false} />}</form.AppField>
      <form.AppField name="contact_email">
        {(field) => <field.Text label="Contact email" description="The certificate provider writes here about problems with your certificates." type="email" />}
      </form.AppField>
      {preset?.eab || settings.eab_kid ? (
        <>
          <form.AppField name="eab_kid">
            {(field) => <field.Text label="Provider account ID (EAB key ID)" description="From your certificate provider’s dashboard." mono spellCheck={false} />}
          </form.AppField>
          <WriteOnly label="Provider account key (EAB HMAC key)" isSet={settings.eab_hmac_key_set} editing={replacingHmac} onEdit={() => setReplacingHmac(true)}>
            <form.AppField name="eab_hmac_key">{(field) => <field.Text label="Provider account key (EAB HMAC key)" type="password" autoComplete="new-password" />}</form.AppField>
          </WriteOnly>
        </>
      ) : null}
      <form.AppField name="key_type">
        {(field) => <field.Select label="Key type" description="Used for new certificates. Every certificate gets a fresh key." aria-label="Key type" options={KEY_TYPES} fallback={settings.key_type} />}
      </form.AppField>
      <form.AppField name="renew_before_days">
        {(field) => <field.Number label="Renew before expiry" description="Short-lived certificates renew at half their lifetime." unit="days" min={1} format={{ useGrouping: false }} />}
      </form.AppField>
      <form.AppField name="auto_issue">{(field) => <field.Switch label="Get certificates automatically" description="Each domain routed to a server gets one." />}</form.AppField>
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
