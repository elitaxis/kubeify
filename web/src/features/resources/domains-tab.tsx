import { useSelector } from "@tanstack/react-form"
import { ArrowDown, ArrowUp, X } from "lucide-react"
import { useRef, useState, type ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { ActionMenu } from "@/components/ui/action-menu"
import { showFieldErrors, submitDialog, useAppForm } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { Copyable } from "@/components/ui/copyable"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { Disclosure } from "@/components/ui/disclosure"
import { SelectInput, FieldRow } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { Status, type Tone } from "@/components/ui/status"
import { Tag } from "@/components/ui/tag"
import { CertStatusView } from "@/components/certs/cert-status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import type { HostCertStatus } from "@/features/certs/types"
import {
  ManagedNameStatus,
  OriginPullTakeOverButton,
  ProxyAdoptedButton,
  TakeOverButton,
  WildcardRuleButton,
  recordsText,
  unapprovedOverlap,
} from "@/features/cloudflare/managed-dns"
import { dnsAdvice, zoneOf } from "@/features/cloudflare/text"
import { PROXY_OPTIONS, type ProxyChoice } from "@/features/cloudflare/types"
import { WrappingStatus } from "@/features/cloudflare/wrapping-status"
import { LoadError } from "@/features/shared/load-error"
import { PublishConfirm, publishesNow } from "@/features/shared/would-publish"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { AttachedMiddleware, DnsCheck, Domain, DomainAccess, DomainList, MiddlewareList, RoutingSettings, WouldPublish } from "@/lib/api/types"
import { dnsInstruction, kindLabel, move, upstreamLabel } from "@/features/certs/middleware-model"
import { middlewaresPath } from "@/features/certs/middlewares"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import { domainsKey, exposure, exposureLabel, isTailscaleOnly, privateAddress, refreshDomains, routed, servicesPhrase, useGenerateDomain } from "./address"
import { CustomerDomains } from "./customer-domains"
import { useKubernetes } from "./kubernetes"
import { PasswordUsers, type UserDraft } from "./password-users"
import { useResourceLinks } from "./links"
import { serverName, useResource } from "./resource-screen"
import { accessState, mayStillBePublic, tailscaleInstruction, tailscaleRefusal, unreachable } from "./tailscale"
import { AccessProblemNotice, projectAccessLink, TailscaleSetup } from "./tailscale-parts"
import styles from "./resources.module.css"

type WwwRedirect = "none" | "www_to_apex" | "apex_to_www"

const dnsTone: Record<string, Tone> = { ok: "success", proxied: "idle", mismatch: "warning", unresolved: "warning", unknown: "idle" }
const dnsLabel: Record<string, string> = { ok: "Points to Kubeify", proxied: "Through Cloudflare", mismatch: "Points elsewhere", unresolved: "Doesn’t resolve", unknown: "Address unknown" }

function summary(d: Domain): string {
  const parts: string[] = []
  parts.push(d.https_redirect ? "HTTPS only" : "HTTP and HTTPS")
  if (d.www_alias) parts.push(`${d.www_alias} redirects here`)
  if (d.path_prefix !== "/" && d.strip_prefix) parts.push("prefix removed")
  if (d.basic_auth_users.length) parts.push(`password prompt (${d.basic_auth_users.length})`)
  if (d.ip_allowlist.length) parts.push(`${d.ip_allowlist.length} allowed ${d.ip_allowlist.length === 1 ? "range" : "ranges"}`)
  if (d.rate_limit) parts.push(`${d.rate_limit.average} requests per second per visitor`)
  const headers = Object.keys(d.request_headers).length + Object.keys(d.response_headers).length
  if (headers) parts.push(`${headers} HTTP ${headers === 1 ? "header" : "headers"}`)
  if (d.middlewares.length) parts.push(d.middlewares.map((m) => m.name).join(" → "))
  const upstream = upstreamLabel(d.upstream_scheme, d.upstream_insecure_skip_verify)
  if (upstream) parts.push(upstream)
  return parts.join(" · ")
}

function headersToText(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([name, value]) => `${name}: ${value}`)
    .join("\n")
}

function textToHeaders(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of text.split("\n")) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const at = trimmed.indexOf(":")
    if (at < 0) out[trimmed] = ""
    else out[trimmed.slice(0, at).trim()] = trimmed.slice(at + 1).trim()
  }
  return out
}

// Field errors by the request's top-level field; nested ones ("ip_allowlist/2", "basic_auth/0/password") keep their
// position in the message.
function domainErrors(caught: unknown): Record<string, string> {
  if (!(caught instanceof ApiError)) return {}
  const out: Record<string, string> = {}
  for (const item of caught.fieldErrors) {
    const [head = item.field, ...rest] = item.field.split("/")
    const where = rest.length ? `${/^\d+$/.test(rest[0] ?? "") ? `Entry ${Number(rest[0]) + 1}` : rest[0]}${rest.length > 1 ? ` ${rest.slice(1).join(" ")}` : ""}: ` : ""
    const message = `${where}${item.message}`
    out[head] = out[head] ? `${out[head]} ${message}` : message
  }
  return out
}

// A name another resource has comes without a field.
function domainSaveErrors(caught: unknown): Record<string, string> {
  const byField = domainErrors(caught)
  if (caught instanceof ApiError && caught.status === 409) byField.hostname ??= errorMessage(caught)
  return byField
}

function DnsResult({ check }: { check: DnsCheck }) {
  return <WrappingStatus tone={dnsTone[check.status] ?? "idle"} label={dnsLabel[check.status] ?? check.status} detail={check.message} />
}

function NarrowCert({ status }: { status: HostCertStatus | undefined }) {
  return status ? <CertStatusView status={status} compact /> : null
}

// A row's DNS state: the managed record at Cloudflare (n78, no lookup needed), else a lookup's answer. `brief`: the
// state alone, for the line under the name on a phone.
function DnsState({ domain, check, brief = false }: { domain: Domain; check: DnsCheck | "checking" | undefined; brief?: boolean }) {
  const managed = domain.cloudflare.find((n) => n.hostname === domain.hostname)
  if (managed) return <ManagedNameStatus name={managed} brief={brief} />
  if (check === "checking") return <Status tone="progress" label="Checking…" live />
  if (check) return brief ? <WrappingStatus tone={dnsTone[check.status] ?? "idle"} label={dnsLabel[check.status] ?? check.status} /> : <DnsResult check={check} />
  return null
}

export function DomainsTab() {
  const { resource } = useResource()
  if (resource.kind === "volume") return <p className={styles.later}>Storage has no domains.</p>
  return <DomainsPanel />
}

function DomainsPanel() {
  const { resource, perms, servers } = useResource()
  const key = `/resources/${resource.id}/domains`
  const list = useApi<DomainList>(key)
  const [editing, setEditing] = useState<Domain | "new" | null>(null)
  const [deleting, setDeleting] = useState<Domain | null>(null)
  const [dns, setDns] = useState<Record<string, DnsCheck | "checking">>({})
  const canManage = perms.can("domain:manage")
  const routing = list.data?.routing
  // One request for every name's certificate state (at most 100 per call).
  const names = [...new Set((list.data?.domains ?? []).map((d) => d.hostname))].slice(0, 100)
  const certs = useApi<{ items: HostCertStatus[] }>(names.length ? `/orgs/${resource.org_id}/certificates/status?hostnames=${encodeURIComponent(names.join(","))}` : null)
  const certFor = (hostname: string) => certs.data?.items.find((item) => item.hostname === hostname)
  const count = list.data?.domains?.length ?? 0
  // The edge's state concerns this resource's names: with none, there's nothing for it to apply here.
  const applying = Boolean(count > 0 && routing && !routing.in_sync && !routing.last_error)

  // While the edge catches up, look again every few seconds (only while the page is visible); slower for a name that
  // may still be public, which can wait for a server that is offline.
  usePolling(applying || mayStillBePublic(list.data?.domains ?? []) ? key : null, applying ? 3000 : 10_000)

  // A check answers for the name and who could open it when it was asked: after a change it no longer shows.
  const dnsOf = (d: Domain) => `${d.id} ${d.hostname} ${d.effective_access}`
  const checkDns = async (d: Domain) => {
    const asked = dnsOf(d)
    setDns((current) => ({ ...current, [asked]: "checking" }))
    try {
      const result = await api.get<DnsCheck>(`/domains/${d.id}/dns`)
      setDns((current) => ({ ...current, [asked]: result }))
    } catch (caught) {
      setDns((current) => {
        const next = { ...current }
        delete next[asked]
        return next
      })
      notify.error("Couldn’t check the DNS record", { description: errorMessage(caught) })
    }
  }

  const columns: Column<Domain>[] = [
    {
      key: "domain",
      header: "Domain",
      sortValue: (row) => `${row.hostname}${row.path_prefix}`,
      cell: (row) => (
        <StackedCell
          primary={
            <span className={styles.inline}>
              {row.hostname.startsWith("*.") ? (
                <span className="mono" translate="no">
                  {row.hostname}
                  {row.path_prefix === "/" ? "" : row.path_prefix}
                </span>
              ) : (
                <a className="mono" href={row.url} target="_blank" rel="noreferrer" translate="no">
                  {row.hostname}
                  {row.path_prefix === "/" ? "" : row.path_prefix}
                </a>
              )}
              {isTailscaleOnly(row) ? <Tag>Tailscale only</Tag> : null}
            </span>
          }
          secondary={
            <>
              {row.kind === "custom" ? summary(row) : `${row.kind === "preview" ? "Preview name" : "Generated name"} · ${summary(row)}`}
              {row.access_problem ? (
                <span className={styles.rowProblem}>
                  <Status tone={accessState(row.access_problem).tone} label={accessState(row.access_problem).label} />
                </span>
              ) : null}
              {/* Phones drop the Certificate and DNS columns: their states move under the name. */}
              <span className={styles.narrowStates}>
                <NarrowCert status={certFor(row.hostname)} />
                <DnsState domain={row} check={dns[dnsOf(row)]} brief />
              </span>
            </>
          }
        />
      ),
    },
    {
      key: "target",
      header: "Sends traffic to",
      mono: true,
      hideOnNarrow: true,
      cell: (row) => `${row.component ? `${row.component}:` : ""}${row.target_port}`,
    },
    {
      key: "certificate",
      header: "HTTPS certificate",
      hideOnNarrow: true,
      cell: (row) => {
        const status = certFor(row.hostname)
        // Never shortened to "Issuin…": the column is as wide as its state.
        return status ? (
          <span className={styles.certCell}>
            <CertStatusView status={status} compact />
          </span>
        ) : (
          <span className={styles.muted}>{certs.error ? "Unavailable" : "—"}</span>
        )
      },
    },
    {
      key: "dns",
      header: "DNS",
      hideOnNarrow: true,
      cell: (row) => {
        const state = <DnsState domain={row} check={dns[dnsOf(row)]} />
        if (row.cloudflare.some((n) => n.hostname === row.hostname) || dns[dnsOf(row)]) return state
        return (
          <Button variant="ghost" size="sm" onClick={() => void checkDns(row)}>
            Check
          </Button>
        )
      },
    },
    ...(canManage
      ? [
          {
            key: "actions",
            header: "",
            align: "end" as const,
            width: "3rem",
            cell: (row: Domain) => (
              <ActionMenu
                label={`Actions for ${row.hostname}${row.path_prefix === "/" ? "" : row.path_prefix}`}
                items={[
                  { id: "edit", label: "Edit…", onSelect: () => setEditing(row) },
                  { id: "delete", label: "Remove…", danger: true, separated: true, onSelect: () => setDeleting(row) },
                ]}
              />
            ),
          },
        ]
      : []),
  ]

  const refresh = () => refreshDomains(resource)

  return (
    <div className={styles.panel}>
      {routing?.last_error ? (
        <Notice tone="danger" title="The server didn’t apply the latest web traffic settings">
          {routing.last_error} Kubeify retries on its own.
        </Notice>
      ) : null}
      {unreachable(list.data?.domains ?? []).map((group) => (
        <AccessProblemNotice key={group.code} group={group} server={serverName(servers, resource.server_id)} />
      ))}
      {routing?.warnings.length ? <Notice tone="warning" title="Warnings about web traffic">{routing.warnings.join(" ")}</Notice> : null}
      <Section
        id="domains"
        title="Domains"
        actions={
          <span className={styles.inline}>
            {routing && count > 0 ? (
              applying ? (
                <Status tone="progress" label="Applying" live />
              ) : routing.in_sync && routing.revision > 0 ? (
                <Status tone="success" label="Up to date" />
              ) : null
            ) : null}
            {canManage && !(list.data && (list.data.domains ?? []).length === 0) ? (
              <Button size="sm" onClick={() => setEditing("new")} disabledReason={resource.server_id ? null : "Deploy it first. Addresses point to the server it runs on."}>
                Add domain
              </Button>
            ) : null}
          </span>
        }
      >
        {list.error ? (
          <LoadError error={list.error} onRetry={() => list.reload()} what="domains" />
        ) : list.data && (list.data.domains ?? []).length === 0 ? (
          <NoDomains list={list.data} onAdd={canManage ? () => setEditing("new") : undefined} />
        ) : (
          <DataTable
            label={`Domains of ${resource.name}`}
            columns={columns}
            rows={list.data?.domains ?? []}
            rowKey={(row) => row.id}
            loading={list.loading && !list.data}
            empty="No domains."
          />
        )}
        {list.data?.domains?.length ? (
          <p className={styles.tableNote}>
            Changes apply within seconds, without a deploy. A certificate is issued once the name points to the server.
            {list.data.domains.some(isTailscaleOnly) ? " Tailscale-only names need a DNS provider or your own certificate for HTTPS." : ""}
          </p>
        ) : null}
      </Section>
      {resource.kind === "app" || resource.kind === "service" ? <CustomerDomains /> : null}
      {editing ? (
        <DomainDialog
          key={editing === "new" ? "new" : editing.id}
          domain={editing === "new" ? null : editing}
          ports={list.data?.ports ?? []}
          compose={list.data?.compose ?? false}
          ingress={list.data?.ingress_hostname ?? null}
          anyServer={list.data?.route_from_any_server ?? false}
          tailscale={list.data?.tailscale}
          siblings={(list.data?.domains ?? []).filter((d) => editing === "new" || d.id !== editing.id)}
          managedZones={[...new Set((list.data?.domains ?? []).flatMap((d) => d.cloudflare.map((n) => n.zone)))]}
          onClose={() => setEditing(null)}
          onSaved={refresh}
        />
      ) : null}
      {deleting ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setDeleting(null))}
          title={`Remove ${deleting.hostname}${deleting.path_prefix === "/" ? "" : deleting.path_prefix}?`}
          description="Visitors to it stop reaching this app within seconds. Its HTTPS certificate is kept until it expires."
          confirmLabel="Remove domain"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/domains/${deleting.id}`)
            announce(`Removed ${deleting.hostname}`)
            setDeleting(null)
            await refresh()
          }}
        />
      ) : null}
    </div>
  )
}

// No domains: the app is private, which is the default (decision n56), not a problem. Say who can reach it and
// at what address, with publishing one click away: a generated name when the org has a base for one, or your own
// name. When a name can't be generated, one line says why and who fixes it where; an instance admin can turn on
// sslip.io names right here (saying first what that publishes in other environments). A published port or the host's network already
// makes it public at the server's address, so then it says that instead of "private".
function NoDomains({ list, onAdd }: { list: DomainList; onAdd?: () => void }) {
  const { resource, project, environment, perms, servers } = useResource()
  const { instanceAdmin } = useWorkspace()
  const orgPerms = usePermissions({ orgId: resource.org_id })
  const links = useResourceLinks()
  const { generate, generating } = useGenerateDomain(resource)
  const reason = list.generated_available ? null : (list.generated_unavailable ?? null)
  const tailscaleOnly = project?.tailscale_only ?? false
  // Instant addresses (sslip.io) are always public: a Tailscale-only project names apps under a domain of its own.
  const needsBase = tailscaleOnly && !list.generated_available && !["no_port", "not_placed", "compose"].includes(reason ?? "")
  const canGenerate = perms.can("domain:manage") && list.generated_available
  const placed = Boolean(resource.server_id)
  const portless = reason === "no_port"
  const address = privateAddress(resource)
  const where = environment?.name ?? "this environment"
  const reach = exposure(resource, list)
  const server = serverName(servers, resource.server_id)
  // The name sslip.io would give this app: the same `<resource>-<environment>-<project>` label as every generated
  // name, under an example address.
  const sslipExample = `${generatedLabel([resource.slug, environment?.slug, project?.slug])}.203-0-113-7.sslip.io`
  const sslip = useSslipNames(resource.id, reason === "no_generated_base" && instanceAdmin && !tailscaleOnly)

  const why =
    needsBase ? (
      instanceAdmin || orgPerms.can("settings:manage") ? (
        <>
          Generated addresses in a Tailscale-only project need a domain of your own; instant addresses (sslip.io) are always public.{" "}
          {instanceAdmin ? (
            <Link className="link" to="/settings/instance/domains">
              Set a domain for generated addresses
            </Link>
          ) : (
            <Link className="link" to="/settings/certificates" hash="generated-domains">
              Set a domain for generated addresses
            </Link>
          )}
          .
        </>
      ) : (
        "Generated addresses in a Tailscale-only project need a domain that an organization admin or a Kubeify admin sets up. Ask one of them."
      )
    ) : reason === "no_generated_base" ? (
      instanceAdmin ? (
        <>
          Generated addresses aren’t set up yet. Instant addresses (sslip.io) such as <span className="mono">{sslipExample}</span> need no DNS setup, but turning them on{" "}
          {publishesNow(sslip.waiting) ?? "also names apps already waiting for one"}. Or{" "}
          <Link className="link" to="/settings/instance/domains">
            set a domain for generated addresses
          </Link>
          .
        </>
      ) : orgPerms.can("settings:manage") ? (
        <>
          Generated addresses need a domain of your own. Set one in{" "}
          <Link className="link" to="/settings/certificates" hash="generated-domains">
            Settings, Domains and certificates
          </Link>
          , or ask a Kubeify admin for one.
        </>
      ) : (
        "Generated addresses need a domain that an organization admin or a Kubeify admin sets up. Ask one of them."
      )
    ) : reason === "no_public_address" ? (
      instanceAdmin && resource.server_id ? (
        <>
          Instant addresses (sslip.io) are made from the server’s public IP address, and {server ?? "its server"} has none Kubeify can use. Set it in{" "}
          <Link className="link" to="/servers/$serverId/settings" params={{ serverId: resource.server_id }} hash="server-routing">
            {server ?? "the server"}, Settings
          </Link>
          .
        </>
      ) : (
        "Instant addresses (sslip.io) need the server’s public IP address, which a Kubeify admin sets in the server’s settings."
      )
    ) : portless ? (
      <>
        {resource.name} has no port, so it can’t get an address. Add a port in <Link className="link" {...links.tab(resource.id, "settings")}>Settings</Link>.
      </>
    ) : reason === "not_placed" ? (
      "Deploy it first. Addresses point to the server it runs on."
    ) : reason === "compose" ? (
      "A compose app gets an address per service: add a domain that names the service."
    ) : null

  if (!routed(resource)) {
    return <p className={styles.muted}>{onAdd ? `No domains yet. ${dnsInstruction(list.ingress_hostname, list.route_from_any_server)} Then add the name here.` : "No domains."}</p>
  }
  const at = server ? `${server}’s address` : "the server’s address"
  // One row of actions with one primary: a generated name when one can be made, else (for instance admins, with no
  // base) sslip.io names; your own name beside it.
  const primary = canGenerate ? (
    <Button variant="primary" size="sm" onClick={() => void generate()} pending={generating}>
      Generate domain
    </Button>
  ) : sslip.enabled && !sslip.failed ? (
    sslip.button
  ) : null
  return (
    <div className={styles.emptyBlock}>
      {reach.kind === "public-port" ? (
        <p>
          <strong>{exposureLabel(reach)}.</strong> Anyone who can reach {at} can open {servicesPhrase(reach.services) ?? resource.name} there, without a domain
          {address ? (
            <>
              . Other apps in {where} use <Copyable value={address} label="private address" />
            </>
          ) : null}
          .
        </p>
      ) : reach.kind === "public-host-network" ? (
        <p>
          <strong>{exposureLabel(reach)}.</strong> {sharing(resource.name, reach.services)} the server’s network, so every port it listens on is open at {at}.
        </p>
      ) : (
        <p>
          <strong>Private.</strong> Only other apps in {where} can reach {resource.name}
          {address ? (
            <>
              , at <Copyable value={address} label="private address" />
            </>
          ) : (
            "."
          )}
        </p>
      )}
      {tailscaleOnly || why ? (
        <div className={styles.reason}>
          {tailscaleOnly ? (
            <p>
              This project is Tailscale only: a domain here opens only from devices on your Tailscale network.
              {project ? (
                <>
                  {" "}
                  <Link className="link" {...projectAccessLink(project.id)}>
                    Project settings
                  </Link>
                </>
              ) : null}
            </p>
          ) : null}
          {why ? <p>{why}</p> : null}
        </div>
      ) : null}
      {placed && !portless && (primary || onAdd) ? (
        <div className={styles.formActions}>
          {primary}
          {onAdd ? (
            <Button variant={primary ? "secondary" : "primary"} size="sm" onClick={onAdd}>
              Add custom domain
            </Button>
          ) : null}
        </div>
      ) : !onAdd && !primary ? (
        <p className={styles.muted}>Ask someone who can manage domains to give it an address.</p>
      ) : null}
      {sslip.dialog}
    </div>
  )
}

// The label every generated name starts with (`names::label` on the server): the parts lowercased, anything but
// letters and digits made a dash, joined with dashes, at most 63 characters.
function generatedLabel(parts: readonly (string | undefined)[]): string {
  const label = parts
    .map((part) =>
      (part ?? "")
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, ""),
    )
    .filter(Boolean)
    .join("-")
  return (label || "app").slice(0, 63).replace(/-+$/, "")
}

// "web shares" for a single workload, "The agent service shares" for a stack's services on the host's network.
function sharing(name: string, services: readonly string[]): string {
  const phrase = servicesPhrase(services)
  if (!phrase) return `${name} shares`
  return `${phrase.charAt(0).toUpperCase()}${phrase.slice(1)} ${services.length === 1 ? "shares" : "share"}`
}

// For instance admins when no generated name can be made: one click turns on sslip.io names for the instance
// (`PUT /instance/routing`), which makes "Generate domain" available. It also names, within seconds, every app already
// waiting for one in any org (environments that publish every app, pull request previews): the API counts them, and
// the action says so and asks first.
function useSslipNames(resourceId: string, enabled: boolean): { enabled: boolean; failed: boolean; waiting?: WouldPublish; button: ReactNode; dialog: ReactNode } {
  const settings = useApi<RoutingSettings>(enabled ? "/instance/routing" : null)
  const waiting = settings.data?.would_publish?.sslip
  const [saving, setSaving] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const turnOn = async () => {
    await api.put("/instance/routing", { sslip_enabled: true })
    announce("Instant addresses (sslip.io) are on")
    await invalidate(domainsKey(resourceId), "/instance/routing")
  }
  const button = (
    <Button
      variant="primary"
      size="sm"
      disabled={!settings.data}
      pending={saving}
      onClick={async () => {
        if (waiting?.resources) {
          setConfirming(true)
          return
        }
        setSaving(true)
        try {
          await turnOn()
        } catch (caught) {
          notify.error("Couldn’t turn on instant addresses", { description: errorMessage(caught) })
        } finally {
          setSaving(false)
        }
      }}
    >
      Use instant addresses (sslip.io)
    </Button>
  )
  const dialog = waiting?.resources ? <PublishConfirm value={waiting} open={confirming} onOpenChange={setConfirming} confirmLabel="Use instant addresses" onConfirm={turnOn} /> : null
  return { enabled, failed: Boolean(settings.error), waiting, button, dialog }
}

// Named like the request's fields; the texts and the limit's switch become what it takes when it is sent.
interface DomainDraft {
  hostname: string
  access: DomainAccess
  path_prefix: string
  strip_prefix: boolean
  target_port: number | null
  component: string
  https_redirect: boolean
  www_redirect: WwwRedirect
  request_headers: string
  response_headers: string
  ip_allowlist: string
  limited: boolean
  // The limit's average: what is wrong with the limit shows here.
  rate_limit: number | null
  burst: number | null
  basic_auth: UserDraft[]
  upstream_scheme: "http" | "https"
  upstream_insecure_skip_verify: boolean
  middlewares: AttachedMiddleware[]
  cloudflare_proxy: ProxyChoice
}

const hostOf = (text: string) => text.trim().toLowerCase()

function DomainDialog({
  domain,
  ports,
  compose,
  ingress,
  anyServer,
  tailscale,
  siblings,
  managedZones,
  onClose,
  onSaved,
}: {
  domain: Domain | null
  ports: readonly number[]
  compose: boolean
  ingress: string | null
  anyServer: boolean
  tailscale: DomainList["tailscale"] | undefined
  // The resource's other domains: every path of one name opens for the same people.
  siblings: readonly Domain[]
  // Zones a Cloudflare connection keeps this org's records in (from the names it manages already).
  managedZones: readonly string[]
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  const { resource, project, servers } = useResource()
  const { kubernetes } = useKubernetes(resource.id)
  // The project's switch decides for every name in it; the name's own choice is kept for when it is off again.
  const forced = Boolean(project?.tailscale_only) || domain?.access_source === "project"
  const available = useApi<MiddlewareList>(middlewaresPath(resource.org_id))
  const isDatabase = resource.kind === "database"
  const [dns, setDns] = useState<DnsCheck | "checking" | null>(null)
  const defaultValues: DomainDraft = {
    hostname: domain?.hostname ?? "",
    access: domain?.access ?? "public",
    path_prefix: domain?.path_prefix ?? "/",
    strip_prefix: domain?.strip_prefix ?? false,
    target_port: domain?.target_port ?? ports[0] ?? null,
    component: domain?.component ?? "",
    https_redirect: domain?.https_redirect ?? true,
    www_redirect: (domain?.www_redirect as WwwRedirect | undefined) ?? "none",
    request_headers: headersToText(domain?.request_headers ?? {}),
    response_headers: headersToText(domain?.response_headers ?? {}),
    ip_allowlist: (domain?.ip_allowlist ?? []).join("\n"),
    limited: Boolean(domain?.rate_limit),
    rate_limit: domain?.rate_limit?.average ?? 20,
    burst: domain?.rate_limit?.burst ?? 50,
    basic_auth: (domain?.basic_auth_users ?? []).map((username) => ({ username, password: "", stored: true })),
    upstream_scheme: domain?.upstream_scheme ?? "http",
    upstream_insecure_skip_verify: domain?.upstream_insecure_skip_verify ?? false,
    middlewares: domain?.middlewares ?? [],
    cloudflare_proxy: domain?.cloudflare_proxy ?? "auto",
  }
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      const host = hostOf(value.hostname)
      const body = {
        hostname: host,
        path_prefix: value.path_prefix.trim() || "/",
        strip_prefix: value.strip_prefix,
        target_port: value.target_port,
        component: compose ? value.component.trim() || null : null,
        https_redirect: value.https_redirect,
        www_redirect: value.www_redirect,
        request_headers: textToHeaders(value.request_headers),
        response_headers: textToHeaders(value.response_headers),
        ip_allowlist: value.ip_allowlist
          .split(/[\s,]+/)
          .map((entry) => entry.trim())
          .filter(Boolean),
        rate_limit: value.limited && value.rate_limit && value.burst ? { average: value.rate_limit, burst: value.burst } : null,
        basic_auth: value.basic_auth
          .filter((user) => user.username.trim())
          .map((user) => ({ username: user.username.trim(), ...(user.password ? { password: user.password } : {}) })),
        upstream_scheme: value.upstream_scheme,
        upstream_insecure_skip_verify: value.upstream_scheme === "https" && value.upstream_insecure_skip_verify,
        ...(isDatabase
          ? {}
          : {
              middlewares: value.middlewares.map((m) => m.id),
              // What the project decides stays out: both choices are kept for when its switch is off again. Cloudflare
              // can't reach a Tailscale-only name, so its own choice never comes with "through Cloudflare".
              ...(forced ? {} : { access: value.access, cloudflare_proxy: value.access === "tailscale" && value.cloudflare_proxy === "on" ? ("auto" as const) : value.cloudflare_proxy }),
            }),
      }
      if (domain) await api.put(`/domains/${domain.id}`, body)
      else await api.post(`/resources/${resource.id}/domains`, body)
      announce(domain ? `Saved ${host}` : `Added ${host}`)
      await onSaved()
    },
  })
  const { hostname, access, path_prefix: pathPrefix, target_port: port, limited, upstream_scheme: scheme } = useSelector(form.store, (state) => state.values)
  const fieldMeta = useSelector(form.store, (state) => state.fieldMeta)
  const errorOf = (name: keyof DomainDraft): string | undefined => {
    const message: unknown = fieldMeta[name]?.errors[0]
    return typeof message === "string" ? message : undefined
  }

  const host = hostOf(hostname)
  const tailscaleOnly = !isDatabase && (forced || access === "tailscale")
  const refusal = tailscaleRefusal(domain, kubernetes)
  const managedZone = domain?.cloudflare[0]?.zone ?? zoneOf(host, managedZones)
  const server = serverName(servers, resource.server_id)
  const apex = host.startsWith("www.") ? host.slice(4) : host
  const wwwOptions = [
    { value: "none", label: "No redirect" },
    { value: "www_to_apex", label: host && !host.startsWith("www.") ? `www.${host} → ${host}` : "www → this name", disabled: host.startsWith("www.") || host.startsWith("*.") },
    { value: "apex_to_www", label: host.startsWith("www.") ? `${apex} → ${host}` : "Apex → this www name", disabled: !host.startsWith("www.") },
  ]

  // Each fold is open from the start when something in it is set, and opens by itself when something in it is wrong.
  const [httpsOpen] = useState(() => Boolean(domain && (!domain.https_redirect || domain.www_redirect !== "none" || domain.upstream_scheme === "https" || (domain.cloudflare_proxy ?? "auto") !== "auto" || domain.cloudflare.length)))
  const [accessOpen] = useState(() => Boolean(domain && (domain.basic_auth_users.length || domain.ip_allowlist.length || domain.rate_limit || domain.middlewares.length)))
  const [headersOpen] = useState(() => Boolean(domain && (Object.keys(domain.request_headers).length || Object.keys(domain.response_headers).length)))
  const httpsWrong = (["cloudflare_proxy", "www_redirect", "upstream_scheme", "upstream_insecure_skip_verify"] as const).some(errorOf)
  const accessWrong = (["middlewares", "basic_auth", "ip_allowlist", "rate_limit"] as const).some(errorOf)
  const headersWrong = (["request_headers", "response_headers"] as const).some(errorOf)

  // The latest check: its answer is for this name and access, so a change of either drops it, a late one included.
  const asked = useRef(0)
  const clearDns = () => {
    asked.current += 1
    setDns(null)
  }
  const checkDns = async () => {
    const mine = ++asked.current
    setDns("checking")
    try {
      const result = await api.post<DnsCheck>(`/resources/${resource.id}/domains/dns-check`, { hostname: host, ...(isDatabase || forced ? {} : { access }) })
      if (asked.current === mine) setDns(result)
    } catch (caught) {
      if (asked.current !== mine) return
      setDns(null)
      showFieldErrors(form, domainErrors(caught))
    }
  }

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={domain ? `Edit ${domain.hostname}` : "Add domain"}
      description={dnsAdvice(managedZone, tailscaleOnly ? tailscaleInstruction(tailscale, server) : dnsInstruction(ingress, anyServer))}
      submitLabel={domain ? "Save domain" : "Add domain"}
      submitDisabled={!host || port === null}
      onSubmit={() => submitDialog(form, { errorsFor: domainSaveErrors })}
    >
      <FieldRow>
        <form.AppField
          name="hostname"
          listeners={{
            onChange: ({ value }) => {
              clearDns()
              const same = siblings.find((d) => d.hostname === hostOf(value))
              if (same) form.setFieldValue("access", same.access)
            },
          }}
        >
          {(field) => (
            <field.Text
              label="Domain"
              description="A name like app.example.com, or *.example.com for every subdomain."
              mono
              spellCheck={false}
              autoCapitalize="off"
              autoFocus={!domain}
              placeholder="app.example.com"
              name="domain-hostname"
            />
          )}
        </form.AppField>
        <Button onClick={() => void checkDns()} disabled={!host} pending={dns === "checking"}>
          Check DNS
        </Button>
      </FieldRow>
      {dns === "checking" ? <Status tone="progress" label="Looking up…" live /> : dns ? <DnsResult check={dns} /> : null}
      <div className={styles.formPair}>
        <form.AppField name="path_prefix">
          {(field) => <field.Text label="Path prefix" description="Use / to send every path to the app." mono spellCheck={false} placeholder="/" name="domain-path" />}
        </form.AppField>
        <form.AppField name="target_port">
          {(field) =>
            ports.length > 0 && !compose ? (
              <field.Box label="Port in the app">
                <SelectInput
                  options={ports.map((p) => ({ value: String(p), label: String(p) }))}
                  value={port === null ? null : String(port)}
                  onValueChange={(next) => field.handleChange(next ? Number(next) : null)}
                />
              </field.Box>
            ) : (
              <field.Number label="Port in the app" min={1} max={65535} format={{ useGrouping: false }} />
            )
          }
        </form.AppField>
      </div>
      {compose ? (
        <form.AppField name="component">
          {(field) => <field.Text label="Compose service" description="The service in the compose file that receives the traffic." mono spellCheck={false} placeholder="web" name="domain-component" />}
        </form.AppField>
      ) : null}
      {pathPrefix.trim() !== "/" && pathPrefix.trim() !== "" ? (
        <form.AppField name="strip_prefix">{(field) => <field.Switch label="Remove the prefix" description={`The app sees /x instead of ${pathPrefix.trim()}/x.`} />}</form.AppField>
      ) : null}
      {isDatabase ? null : (
        <div className={styles.accessChoice}>
          {forced ? (
            <Notice
              dot={false}
              title="Tailscale only, set by the project"
              action={
                <Link className="link" {...projectAccessLink(resource.project_id)}>
                  Project settings
                </Link>
              }
            >
              Only devices on your Tailscale network can open it, like every domain in {project?.name ?? "this project"}.
            </Notice>
          ) : (
            <form.AppField name="access" listeners={{ onChange: clearDns }}>
              {(field) => (
                <field.Radio
                  label="Who can open it"
                  name="domain-access"
                  options={[
                    { value: "public", label: "Public", description: "Anyone on the internet." },
                    {
                      value: "tailscale",
                      label: "Tailscale only",
                      description: refusal ?? "Only devices signed in to your Tailscale network (tailnet). The internet gets no answer.",
                      disabled: Boolean(refusal) && access !== "tailscale",
                    },
                  ]}
                />
              )}
            </form.AppField>
          )}
          {!forced && siblings.some((d) => d.hostname === host) ? <p className={styles.note}>Every path of {host} opens for the same people.</p> : null}
          {tailscaleOnly ? <TailscaleSetup tailscale={tailscale} server={server} managed={Boolean(managedZone)} /> : null}
        </div>
      )}
      <div className={styles.folds}>
        <Disclosure title={tailscaleOnly ? "HTTPS" : "HTTPS and Cloudflare"} defaultOpen={httpsOpen} invalid={httpsWrong}>
          <div className={styles.form}>
            {isDatabase || tailscaleOnly ? null : (
              <form.AppField name="cloudflare_proxy">
                {(field) => (
                  <field.Select
                    label="Cloudflare"
                    aria-label="Cloudflare"
                    description={
                      domain?.cloudflare.length
                        ? "Kubeify manages this name’s record at Cloudflare. Through Cloudflare gets a Cloudflare origin certificate and strict encryption for this name only. Direct (DNS only) uses Let’s Encrypt."
                        : "Used when a Cloudflare connection manages this name’s domain (Settings, Cloudflare). Automatic goes through Cloudflare for names its free certificate covers."
                    }
                    options={PROXY_OPTIONS}
                    fallback="auto"
                  />
                )}
              </form.AppField>
            )}
            {(domain?.cloudflare ?? []).map((n) =>
              n.state === "conflict" ? (
                <Notice key={n.hostname} tone="warning" title={`${n.hostname} has records Kubeify didn’t create`}>
                  <p>
                    {recordsText(n.conflicts)}. Kubeify leaves them alone until you take them over; then it points them at {tailscaleOnly ? "the server’s Tailscale addresses" : `your servers${n.proxied ? " through Cloudflare" : ""}`}.
                    {n.ssl_strict_rule && n.proxied_live ? " Kubeify keeps its strict encryption rule for this live name meanwhile." : ""}
                  </p>
                  <TakeOverButton name={n} onDone={onSaved} />
                </Notice>
              ) : tailscaleOnly ? (
                // The rest is about going through Cloudflare, which a Tailscale-only name never does.
                n.state !== "ok" ? <ManagedNameStatus key={n.hostname} name={n} /> : null
              ) : unapprovedOverlap(n).length > 0 ? (
                <Notice
                  key={n.hostname}
                  tone="warning"
                  title={n.ssl_strict_rule ? `${n.hostname}’s encryption rule also covers names Kubeify doesn’t manage` : `${n.hostname}’s encryption rule would cover names Kubeify doesn’t manage`}
                >
                  <p>
                    {n.ssl_strict_rule
                      ? `Kubeify keeps the rule (the site is live): ${unapprovedOverlap(n).join(", ")} get strict encryption too. Accept them, or move them out from under ${n.hostname.slice(2)}.`
                      : n.detail}
                  </p>
                  <WildcardRuleButton name={n} onDone={onSaved} />
                </Notice>
              ) : n.trust_conflict ? (
                <Notice key={n.hostname} tone="warning" title={`${n.hostname} uses another origin-pull certificate`}>
                  <p>{n.trust_conflict}</p>
                  <OriginPullTakeOverButton name={n} onDone={onSaved} />
                </Notice>
              ) : n.adopted_dns_only ? (
                <Notice key={n.hostname} tone="idle" title={`${n.hostname} stays direct (DNS only)`}>
                  <p>Its record already pointed at your servers, so Kubeify kept it as it was. Switch it to go through Cloudflare to hide your servers behind it.</p>
                  <ProxyAdoptedButton name={n} onDone={onSaved} />
                </Notice>
              ) : n.state !== "ok" || n.warning ? (
                <ManagedNameStatus key={n.hostname} name={n} />
              ) : null,
            )}
            <form.AppField name="https_redirect">
              {(field) => <field.Switch label="Redirect HTTP to HTTPS" description="When off, the site also works over plain HTTP." />}
            </form.AppField>
            <form.AppField name="www_redirect">{(field) => <field.Select label="www redirect" options={wwwOptions} fallback="none" />}</form.AppField>
            <form.AppField name="upstream_scheme">
              {(field) => (
                <field.Select
                  label="How Kubeify connects to the app"
                  aria-label="How Kubeify connects to the app"
                  description="Choose HTTPS for apps that only serve encrypted connections on their port (Warpgate’s web UI, for example)."
                  options={[
                    { value: "http", label: "HTTP" },
                    { value: "https", label: "HTTPS" },
                  ]}
                  fallback="http"
                />
              )}
            </form.AppField>
            {scheme === "https" ? (
              <form.AppField name="upstream_insecure_skip_verify">
                {(field) => (
                  <field.Switch
                    label="Don’t check the app’s certificate"
                    description="For a self-signed certificate. Traffic stays encrypted, but Kubeify can’t tell it’s talking to your app. Not available in Kubernetes environments."
                  />
                )}
              </form.AppField>
            ) : null}
            {errorOf("upstream_insecure_skip_verify") ? (
              <Notice tone="danger" title="Can’t skip the certificate check here">
                {errorOf("upstream_insecure_skip_verify")}
              </Notice>
            ) : null}
          </div>
        </Disclosure>
        <Disclosure title="Passwords, IP addresses and limits" defaultOpen={accessOpen} invalid={accessWrong}>
          <div className={styles.form}>
            {isDatabase ? null : (
              <form.AppField name="middlewares">
                {(field) => (
                  <MiddlewarePicker
                    chain={field.state.value}
                    onChange={(next) => field.handleChange(next)}
                    available={available.data?.middlewares ?? []}
                    error={errorOf("middlewares")}
                    loading={!available.data && !available.error}
                  />
                )}
              </form.AppField>
            )}
            <form.AppField name="basic_auth">
              {(field) => <PasswordUsers id="domain-users" title="Password prompt" users={field.state.value} onChange={(next) => field.handleChange(next)} error={errorOf("basic_auth")} />}
            </form.AppField>
            <form.AppField name="ip_allowlist">
              {(field) => <field.Code label="Allowed IP addresses" description="Addresses or ranges like 203.0.113.0/24, one per line. Leave empty to allow everyone." rows={3} spellCheck={false} name="domain-allowlist" />}
            </form.AppField>
            <form.AppField name="limited">{(field) => <field.Switch label="Request limit" description="Per visitor address. Requests over the limit are blocked." />}</form.AppField>
            {limited ? (
              <div className={styles.formPair}>
                <form.AppField name="rate_limit">{(field) => <field.Number label="Requests allowed" unit="per second" min={1} max={100000} format={{ useGrouping: false }} />}</form.AppField>
                <form.AppField name="burst">{(field) => <field.Number label="Short bursts up to" unit="requests" min={1} max={100000} format={{ useGrouping: false }} />}</form.AppField>
              </div>
            ) : null}
          </div>
        </Disclosure>
        <Disclosure title="HTTP headers" defaultOpen={headersOpen} invalid={headersWrong}>
          <div className={styles.form}>
            <form.AppField name="request_headers">
              {(field) => <field.Code label="Request headers" description="Sent to the app. One Name: value per line. An empty value removes the header." rows={3} spellCheck={false} name="domain-request-headers" />}
            </form.AppField>
            <form.AppField name="response_headers">
              {(field) => <field.Code label="Response headers" description="Sent to visitors, in the same format." rows={3} spellCheck={false} name="domain-response-headers" />}
            </form.AppField>
          </div>
        </Disclosure>
      </div>
    </TaskDialog>
  )
}

// The ordered access rules of a domain (decision n61): they run after the domain's own allowed IP addresses, request
// limit and password prompt, top to bottom. Defined in Settings, Domains and certificates.
function MiddlewarePicker({
  chain,
  onChange,
  available,
  error,
  loading,
}: {
  chain: AttachedMiddleware[]
  onChange: (next: AttachedMiddleware[]) => void
  available: readonly { id: string; name: string; kind: string }[]
  error?: string
  loading: boolean
}) {
  const unused = available.filter((m) => !chain.some((c) => c.id === m.id))
  const hint =
    available.length || chain.length
      ? "They run in this order, after the password prompt, allowed IP addresses and request limit below."
      : loading
        ? "Loading…"
        : "None yet. Add them in Settings, Domains and certificates (a sign-in service, for example)."
  return (
    <div role="group" aria-labelledby="domain-rules-title" className={styles.form}>
      <div>
        <p id="domain-rules-title" className={styles.fieldTitle}>
          Access rules
        </p>
        <p className={styles.note}>{hint}</p>
      </div>
      {chain.map((m, index) => (
        <div key={m.id} className={styles.middlewareRow}>
          <span className="mono">{m.name}</span>
          <span className={styles.muted}>{kindLabel(m.kind)}</span>
          <span className={styles.middlewareControls}>
            <Button variant="ghost" size="sm" iconOnly aria-label={`Move ${m.name} up`} disabled={index === 0} onClick={() => onChange(move(chain, index, -1))}>
              <ArrowUp aria-hidden="true" />
            </Button>
            <Button variant="ghost" size="sm" iconOnly aria-label={`Move ${m.name} down`} disabled={index === chain.length - 1} onClick={() => onChange(move(chain, index, 1))}>
              <ArrowDown aria-hidden="true" />
            </Button>
            <Button variant="ghost" size="sm" iconOnly aria-label={`Remove ${m.name}`} onClick={() => onChange(chain.filter((c) => c.id !== m.id))}>
              <X aria-hidden="true" />
            </Button>
          </span>
        </div>
      ))}
      {unused.length ? (
        <SelectInput
          aria-label="Add an access rule"
          placeholder="Add an access rule…"
          options={unused.map((m) => ({ value: m.id, label: `${m.name} (${kindLabel(m.kind)})` }))}
          value={null}
          onValueChange={(id) => {
            const m = unused.find((u) => u.id === id)
            if (m) onChange([...chain, { id: m.id, name: m.name, kind: m.kind }])
          }}
        />
      ) : null}
      {error ? <p className={styles.danger}>{error}</p> : null}
    </div>
  )
}
