"use client"

import { Plus, X } from "lucide-react"
import { useEffect, useState, type CSSProperties } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { ConfirmDialog, TaskDialog } from "@/components/ui/dialog"
import { FormField, NumberField, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { Status, type Tone } from "@/components/ui/status"
import { CertStatusView } from "@/components/certs/cert-status"
import { notify } from "@/components/ui/toast"
import type { HostCertStatus } from "@/features/certs/types"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { DnsCheck, Domain, DomainList, EnvironmentRouting } from "@/lib/api/types"
import { invalidate, setCached, useApi } from "@/lib/data"
import { useResource } from "./resource-screen"
import styles from "./resources.module.css"

type WwwRedirect = "none" | "www_to_apex" | "apex_to_www"

interface UserDraft {
  username: string
  password: string
  stored: boolean
}

const dnsTone: Record<string, Tone> = { ok: "success", proxied: "idle", mismatch: "warning", unresolved: "warning", unknown: "idle" }
const dnsLabel: Record<string, string> = { ok: "Points here", proxied: "Behind Cloudflare", mismatch: "Points elsewhere", unresolved: "Not resolving", unknown: "Address unknown" }

function summary(d: Domain): string {
  const parts: string[] = []
  parts.push(d.https_redirect ? "HTTPS only" : "HTTP and HTTPS")
  if (d.www_alias) parts.push(`${d.www_alias} redirects here`)
  if (d.path_prefix !== "/" && d.strip_prefix) parts.push("prefix removed")
  if (d.basic_auth_users.length) parts.push(`basic auth (${d.basic_auth_users.length})`)
  if (d.ip_allowlist.length) parts.push(`${d.ip_allowlist.length} allowed ${d.ip_allowlist.length === 1 ? "range" : "ranges"}`)
  if (d.rate_limit) parts.push(`${d.rate_limit.average} req/s per client`)
  const headers = Object.keys(d.request_headers).length + Object.keys(d.response_headers).length
  if (headers) parts.push(`${headers} ${headers === 1 ? "header" : "headers"}`)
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

function DnsResult({ check }: { check: DnsCheck }) {
  return <Status tone={dnsTone[check.status] ?? "idle"} label={dnsLabel[check.status] ?? check.status} detail={check.message} />
}

export function DomainsTab() {
  const { resource } = useResource()
  if (resource.kind === "volume") return <p className={styles.later}>Volumes have no domains.</p>
  return <DomainsPanel />
}

function DomainsPanel() {
  const { resource, perms } = useResource()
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
  const applying = Boolean(routing && !routing.in_sync && !routing.last_error)

  // While the edge catches up, look again every few seconds.
  useEffect(() => {
    if (!applying) return
    const timer = setInterval(() => void list.reload(), 3000)
    return () => clearInterval(timer)
  }, [applying, list])

  const checkDns = async (d: Domain) => {
    setDns((current) => ({ ...current, [d.id]: "checking" }))
    try {
      const result = await api.get<DnsCheck>(`/domains/${d.id}/dns`)
      setDns((current) => ({ ...current, [d.id]: result }))
    } catch (caught) {
      setDns((current) => {
        const next = { ...current }
        delete next[d.id]
        return next
      })
      notify.error("DNS check failed", { description: errorMessage(caught) })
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
            row.hostname.startsWith("*.") ? (
              <span className="mono" translate="no">
                {row.hostname}
                {row.path_prefix === "/" ? "" : row.path_prefix}
              </span>
            ) : (
              <a className="mono" href={row.url} target="_blank" rel="noreferrer" translate="no">
                {row.hostname}
                {row.path_prefix === "/" ? "" : row.path_prefix}
              </a>
            )
          }
          secondary={row.kind === "custom" ? summary(row) : `${row.kind === "preview" ? "Preview name" : "Generated name"} · ${summary(row)}`}
        />
      ),
    },
    {
      key: "target",
      header: "Target",
      mono: true,
      hideOnNarrow: true,
      cell: (row) => `${row.component ? `${row.component}:` : ""}${row.target_port}`,
    },
    {
      key: "certificate",
      header: "Certificate",
      hideOnNarrow: true,
      cell: (row) => {
        const status = certFor(row.hostname)
        return status ? <CertStatusView status={status} compact /> : <span className={styles.muted}>{certs.error ? "Unavailable" : "—"}</span>
      },
    },
    {
      key: "dns",
      header: "DNS",
      hideOnNarrow: true,
      cell: (row) => {
        const state = dns[row.id]
        if (state === "checking") return <Status tone="progress" label="Checking…" live />
        if (state) return <DnsResult check={state} />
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

  const refresh = () => invalidate(key, `/orgs/${resource.org_id}/certificates/status`)

  return (
    <div className={styles.panel}>
      {routing?.last_error ? (
        <Notice tone="danger" title="The server’s edge router didn’t apply the latest routing">
          {routing.last_error} Kubeify retries on its own.
        </Notice>
      ) : null}
      {routing?.warnings.length ? <Notice tone="warning" title="Routing warnings">{routing.warnings.join(" ")}</Notice> : null}
      <Section
        id="domains"
        title="Domains"
        description={list.data ? String(list.data.domains.length) : undefined}
        actions={
          <span className={styles.inline}>
            {routing ? (
              applying ? (
                <Status tone="progress" label="Applying" live />
              ) : routing.in_sync && routing.revision > 0 ? (
                <Status tone="success" label="Edge up to date" />
              ) : null
            ) : null}
            {canManage && !(list.data && (list.data.domains ?? []).length === 0 && resource.server_id) ? (
              <Button size="sm" onClick={() => setEditing("new")} disabled={!resource.server_id}>
                <Plus aria-hidden="true" />
                Add domain
              </Button>
            ) : null}
          </span>
        }
      >
        {list.error ? (
          <LoadError error={list.error} onRetry={() => list.reload()} what="domains" />
        ) : list.data && (list.data.domains ?? []).length === 0 && resource.server_id ? (
          <NoDomains ports={list.data.ports ?? []} compose={list.data.compose ?? false} onAdd={canManage ? () => setEditing("new") : undefined} reload={() => list.reload()} />
        ) : (
          <DataTable
            label={`Domains of ${resource.name}`}
            columns={columns}
            rows={list.data?.domains ?? []}
            rowKey={(row) => row.id}
            loading={list.loading && !list.data}
            empty={resource.server_id ? "No domains yet. Point a DNS record at the server, then add the name here." : "Domains need the resource to be placed on a server first."}
          />
        )}
        {list.data?.domains?.length ? (
          <p className={styles.tableNote}>Changes apply within seconds, without a deploy. Certificates are issued once a name resolves to the server.</p>
        ) : null}
      </Section>
      {editing ? (
        <DomainDialog
          key={editing === "new" ? "new" : editing.id}
          domain={editing === "new" ? null : editing}
          ports={list.data?.ports ?? []}
          compose={list.data?.compose ?? false}
          onClose={() => setEditing(null)}
          onSaved={refresh}
        />
      ) : null}
      {deleting ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => (open ? undefined : setDeleting(null))}
          title={`Remove ${deleting.hostname}${deleting.path_prefix === "/" ? "" : deleting.path_prefix}?`}
          description="Requests for it stop reaching this resource within seconds. Its certificate is kept until it expires."
          confirmLabel="Remove domain"
          tone="danger"
          onConfirm={async () => {
            await api.delete(`/domains/${deleting.id}`)
            notify.success(`Removed ${deleting.hostname}`)
            setDeleting(null)
            await refresh()
          }}
        />
      ) : null}
    </div>
  )
}

// No domains yet: a generated name is one click away (Railway-style), with your own name as the alternative.
// Generated names are an environment setting (every app with a port gets one), and they need a wildcard base or
// sslip.io-style names from an instance admin; when none appears, say so instead of waiting forever.
function NoDomains({ ports, compose, onAdd, reload }: { ports: readonly number[]; compose: boolean; onAdd?: () => void; reload: () => Promise<void> }) {
  const { resource, environment, perms } = useResource()
  const key = `/environments/${resource.environment_id}/routing`
  const routing = useApi<EnvironmentRouting>(key)
  const [waiting, setWaiting] = useState(false)
  const canGenerate = perms.can("domain:manage")
  const envName = environment?.name ?? "this environment"
  const portless = !compose && ports.length === 0

  // Names are made in the background within seconds: look a few times, then give up and explain.
  useEffect(() => {
    if (!waiting) return
    let tries = 0
    const timer = window.setInterval(() => {
      tries += 1
      void reload()
      if (tries >= 8) {
        window.clearInterval(timer)
        setWaiting(false)
      }
    }, 1500)
    return () => window.clearInterval(timer)
  }, [waiting, reload])

  const generate = async () => {
    try {
      const next = await api.put<EnvironmentRouting>(key, { auto_domains: true })
      setCached(key, next)
      notify.success(`Generated domains on in ${envName}`, { description: `Every app in ${envName} gets a name.` })
      setWaiting(true)
    } catch (caught) {
      notify.error("Couldn’t generate a domain", { description: errorMessage(caught) })
    }
  }

  const on = routing.data?.auto_domains === true
  return (
    <div className={styles.emptyBlock}>
      {portless ? (
        <p className={styles.muted}>No domains. {resource.name} has no port to route to; add one in Settings first.</p>
      ) : waiting ? (
        <Status tone="progress" label="Generating a domain…" live />
      ) : on ? (
        <p className={styles.muted}>
          No domains yet. Generated names are on in {envName}, but none was made: they need a wildcard base or sslip.io-style names, which an instance admin sets in
          Settings → Instance → Domains.
        </p>
      ) : canGenerate || onAdd ? (
        <p className={styles.muted}>No domains yet. Generate one, or point a DNS record at the server and add your own.</p>
      ) : (
        <p className={styles.muted}>No domains yet. Adding one needs domain:manage.</p>
      )}
      {!portless && !waiting && (canGenerate || onAdd) ? (
        <div className={styles.formActions}>
          {canGenerate && routing.data && !on ? (
            <Button variant="primary" size="sm" onClick={() => void generate()}>
              Generate a domain
            </Button>
          ) : null}
          {onAdd ? (
            <Button size="sm" onClick={onAdd}>
              <Plus aria-hidden="true" />
              Add domain
            </Button>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

function DomainDialog({
  domain,
  ports,
  compose,
  onClose,
  onSaved,
}: {
  domain: Domain | null
  ports: readonly number[]
  compose: boolean
  onClose: () => void
  onSaved: () => Promise<void>
}) {
  const { resource } = useResource()
  const [hostname, setHostname] = useState(domain?.hostname ?? "")
  const [pathPrefix, setPathPrefix] = useState(domain?.path_prefix ?? "/")
  const [strip, setStrip] = useState(domain?.strip_prefix ?? false)
  const [port, setPort] = useState<number | null>(domain?.target_port ?? ports[0] ?? null)
  const [component, setComponent] = useState(domain?.component ?? "")
  const [httpsRedirect, setHttpsRedirect] = useState(domain?.https_redirect ?? true)
  const [www, setWww] = useState<WwwRedirect>((domain?.www_redirect as WwwRedirect | undefined) ?? "none")
  const [requestHeaders, setRequestHeaders] = useState(headersToText(domain?.request_headers ?? {}))
  const [responseHeaders, setResponseHeaders] = useState(headersToText(domain?.response_headers ?? {}))
  const [allowlist, setAllowlist] = useState((domain?.ip_allowlist ?? []).join("\n"))
  const [limited, setLimited] = useState(Boolean(domain?.rate_limit))
  const [average, setAverage] = useState<number | null>(domain?.rate_limit?.average ?? 20)
  const [burst, setBurst] = useState<number | null>(domain?.rate_limit?.burst ?? 50)
  const [users, setUsers] = useState<UserDraft[]>((domain?.basic_auth_users ?? []).map((username) => ({ username, password: "", stored: true })))
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [dns, setDns] = useState<DnsCheck | "checking" | null>(null)

  const host = hostname.trim().toLowerCase()
  const apex = host.startsWith("www.") ? host.slice(4) : host
  const wwwOptions = [
    { value: "none", label: "No www redirect" },
    { value: "www_to_apex", label: host && !host.startsWith("www.") ? `www.${host} → ${host}` : "www → this name", disabled: host.startsWith("www.") || host.startsWith("*.") },
    { value: "apex_to_www", label: host.startsWith("www.") ? `${apex} → ${host}` : "Apex → this www name", disabled: !host.startsWith("www.") },
  ]

  const checkDns = async () => {
    setDns("checking")
    try {
      setDns(await api.post<DnsCheck>(`/resources/${resource.id}/domains/dns-check`, { hostname: host }))
    } catch (caught) {
      setDns(null)
      setErrors(domainErrors(caught))
    }
  }

  return (
    <TaskDialog
      open
      onOpenChange={(open) => (open ? undefined : onClose())}
      size="lg"
      title={domain ? `Edit ${domain.hostname}` : "Add domain"}
      description="Create an A or AAAA record for the name pointing at this resource’s server first; a CNAME to another name works too."
      submitLabel={domain ? "Save domain" : "Add domain"}
      submitDisabled={!host || port === null}
      onSubmit={async () => {
        setErrors({})
        const body = {
          hostname: host,
          path_prefix: pathPrefix.trim() || "/",
          strip_prefix: strip,
          target_port: port,
          component: compose ? component.trim() || null : null,
          https_redirect: httpsRedirect,
          www_redirect: www,
          request_headers: textToHeaders(requestHeaders),
          response_headers: textToHeaders(responseHeaders),
          ip_allowlist: allowlist
            .split(/[\s,]+/)
            .map((entry) => entry.trim())
            .filter(Boolean),
          rate_limit: limited && average && burst ? { average, burst } : null,
          basic_auth: users
            .filter((user) => user.username.trim())
            .map((user) => ({ username: user.username.trim(), ...(user.password ? { password: user.password } : {}) })),
        }
        try {
          if (domain) await api.put(`/domains/${domain.id}`, body)
          else await api.post(`/resources/${resource.id}/domains`, body)
          notify.success(domain ? `Saved ${host}` : `Added ${host}`, { description: "The edge router picks it up within seconds." })
          await onSaved()
        } catch (caught) {
          const byField = domainErrors(caught)
          if (caught instanceof ApiError && caught.status === 409) byField.hostname ??= errorMessage(caught)
          setErrors(byField)
          if (Object.keys(byField).length > 0) return false
          throw caught
        }
      }}
    >
      <FormField label="Domain" error={errors.hostname} description="A name like app.example.com, or *.example.com for every subdomain.">
        <span className={styles.inline}>
          <TextInput
            mono
            value={hostname}
            onValueChange={(next: string) => {
              setHostname(next)
              setDns(null)
            }}
            spellCheck={false}
            autoCapitalize="off"
            autoFocus={!domain}
            placeholder="app.example.com"
            name="domain-hostname"
          />
          <Button size="sm" onClick={() => void checkDns()} disabled={!host || dns === "checking"}>
            Check DNS
          </Button>
        </span>
      </FormField>
      {dns === "checking" ? <Status tone="progress" label="Looking up…" live /> : dns ? <DnsResult check={dns} /> : null}
      <div className={styles.listRow} style={{ "--cols": 2 } as CSSProperties}>
        <FormField label="Path prefix" error={errors.path_prefix} description="/ routes every path.">
          <TextInput mono value={pathPrefix} onValueChange={(next: string) => setPathPrefix(next)} spellCheck={false} placeholder="/" name="domain-path" />
        </FormField>
        {ports.length > 0 && !compose ? (
          <FormField label="Container port" error={errors.target_port}>
            <SelectInput
              options={ports.map((p) => ({ value: String(p), label: String(p) }))}
              value={port === null ? null : String(port)}
              onValueChange={(next) => setPort(next ? Number(next) : null)}
            />
          </FormField>
        ) : (
          <FormField label="Container port" error={errors.target_port}>
            <NumberField value={port} onValueChange={(next: number | null) => setPort(next)} min={1} max={65535} format={{ useGrouping: false }} />
          </FormField>
        )}
      </div>
      {compose ? (
        <FormField label="Compose service" error={errors.component} description="The service in the compose file that receives the traffic.">
          <TextInput mono value={component} onValueChange={(next: string) => setComponent(next)} spellCheck={false} placeholder="web" name="domain-component" />
        </FormField>
      ) : null}
      {pathPrefix.trim() !== "/" && pathPrefix.trim() !== "" ? (
        <SwitchField label="Remove the prefix" description={`The app sees /x instead of ${pathPrefix.trim()}/x.`} checked={strip} onCheckedChange={(checked: boolean) => setStrip(checked)} />
      ) : null}
      <SwitchField
        label="Redirect HTTP to HTTPS"
        description="Off serves plain HTTP too. Certificate challenges always work over HTTP."
        checked={httpsRedirect}
        onCheckedChange={(checked: boolean) => setHttpsRedirect(checked)}
      />
      <FormField label="www redirect" error={errors.www_redirect}>
        <SelectInput options={wwwOptions} value={www} onValueChange={(next) => setWww((next as WwwRedirect | null) ?? "none")} />
      </FormField>
      <FormField label="Basic auth" error={errors.basic_auth} description={users.length ? "Leave a stored user’s password empty to keep it." : "Ask for a user name and password before anything reaches the app."}>
        <div className={styles.listEditor}>
          {users.map((user, index) => (
            <div key={index} className={styles.listRow} style={{ "--cols": 2 } as CSSProperties}>
              <FormField label="User">
                <TextInput value={user.username} onValueChange={(next: string) => setUsers(users.map((u, at) => (at === index ? { ...u, username: next } : u)))} autoCapitalize="off" spellCheck={false} />
              </FormField>
              <FormField label="Password">
                <TextInput
                  type="password"
                  value={user.password}
                  onValueChange={(next: string) => setUsers(users.map((u, at) => (at === index ? { ...u, password: next } : u)))}
                  autoComplete="new-password"
                  placeholder={user.stored ? "Unchanged" : "8 characters or more"}
                />
              </FormField>
              <Button variant="ghost" size="sm" iconOnly aria-label={`Remove user ${user.username || index + 1}`} onClick={() => setUsers(users.filter((_, at) => at !== index))}>
                <X aria-hidden="true" />
              </Button>
            </div>
          ))}
          <div>
            <Button size="sm" onClick={() => setUsers([...users, { username: "", password: "", stored: false }])}>
              <Plus aria-hidden="true" />
              Add user
            </Button>
          </div>
        </div>
      </FormField>
      <FormField label="Allowed client addresses" error={errors.ip_allowlist} description="IPs or ranges like 203.0.113.0/24, one per line. Empty allows everyone.">
        <textarea className={`${styles.code} ${styles.codeShort}`} value={allowlist} onChange={(event) => setAllowlist(event.target.value)} spellCheck={false} name="domain-allowlist" />
      </FormField>
      <SwitchField label="Rate limit" description="Per client address; extra requests get 429." checked={limited} onCheckedChange={(checked: boolean) => setLimited(checked)} />
      {limited ? (
        <div className={styles.listRow} style={{ "--cols": 2 } as CSSProperties}>
          <FormField label="Requests per second" error={errors.rate_limit}>
            <NumberField value={average} onValueChange={(next: number | null) => setAverage(next)} min={1} max={100000} format={{ useGrouping: false }} />
          </FormField>
          <FormField label="Burst">
            <NumberField value={burst} onValueChange={(next: number | null) => setBurst(next)} min={1} max={100000} format={{ useGrouping: false }} />
          </FormField>
        </div>
      ) : null}
      <FormField label="Request headers" error={errors.request_headers} description="Name: value, one per line. An empty value removes the header.">
        <textarea className={`${styles.code} ${styles.codeShort}`} value={requestHeaders} onChange={(event) => setRequestHeaders(event.target.value)} spellCheck={false} name="domain-request-headers" />
      </FormField>
      <FormField label="Response headers" error={errors.response_headers}>
        <textarea className={`${styles.code} ${styles.codeShort}`} value={responseHeaders} onChange={(event) => setResponseHeaders(event.target.value)} spellCheck={false} name="domain-response-headers" />
      </FormField>
    </TaskDialog>
  )
}
