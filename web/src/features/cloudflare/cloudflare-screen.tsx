"use client"

import { ExternalLink, Plus } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { buttonClass } from "@/components/ui/button-class"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DetailList } from "@/components/ui/detail-list"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, StatusDot, type Tone } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { resourceHref } from "@/features/resources/model"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors, isReason } from "@/lib/api/messages"
import { invalidate, useApi } from "@/lib/data"
import { formatDate, formatRelative } from "@/lib/format"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import styles from "./cloudflare.module.css"
import { LeaveAtCloudflareConfirm, leftBehindFrom, type LeftBehind } from "./leave-confirm"
import { resourcesInUse } from "./left-at-cloudflare"
import { ManagedDns } from "./managed-dns"
import {
  CAPABILITIES,
  connectionPath,
  connectionsPath,
  type CapabilitySummary,
  type CloudflareConnection,
  type CloudflareConnectionList,
  type CloudflareScope,
  type CloudflareZone,
  type Grant,
  type OrgNamesNotice,
  type TokenTemplate,
} from "./types"

const trail = [{ label: "Settings", href: "/settings" as Route }]

export function connectionTone(status: string): Tone {
  switch (status) {
    case "ok":
      return "success"
    case "limited":
      return "warning"
    case "failed":
      return "danger"
    case "error":
      return "warning"
    default:
      return "idle"
  }
}

export function connectionLabel(c: CloudflareConnection): string {
  switch (c.status) {
    case "ok":
      return "Connected, every permission"
    case "limited":
      return "Connected, some permissions missing"
    case "failed":
      return "Cloudflare refused the token"
    case "error":
      return "Couldn’t check"
    default:
      return "Not checked yet"
  }
}

function grantTone(grant: Grant): Tone {
  if (grant === "granted") return "success"
  if (grant === "denied") return "danger"
  if (grant === "unavailable") return "idle"
  return "pending"
}

const GRANT_LABEL: Record<Grant, string> = {
  granted: "allowed",
  denied: "missing",
  unavailable: "not available",
  unknown: "unknown",
}

function summaryTone(s: CapabilitySummary): Tone {
  if (s.status === "granted") return "success"
  if (s.status === "partial") return "warning"
  if (s.status === "denied") return "danger"
  return "idle"
}

function summaryLabel(s: CapabilitySummary, zones: number): string {
  switch (s.status) {
    case "granted":
      return zones === 1 ? "Allowed" : `Allowed on all ${zones} zones`
    case "partial":
      return `Allowed on ${s.granted_zones.length} of ${zones} zones`
    case "denied":
      return "Missing"
    case "unavailable":
      return "Not available on these zones"
    default:
      return "Unknown"
  }
}

// ------------------------------------------------------------- connect

function ConnectDialog({ scope, open, onOpenChange }: { scope: CloudflareScope; open: boolean; onOpenChange: (open: boolean) => void }) {
  const template = useApi<TokenTemplate>(open ? "/cloudflare/token-template" : null)
  const [token, setToken] = useState("")
  const [name, setName] = useState("")
  const [account, setAccount] = useState("")
  const [showAccount, setShowAccount] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const t = template.data
  return (
    <TaskDialog
      open={open}
      onOpenChange={onOpenChange}
      size="lg"
      title="Connect Cloudflare"
      description="Kubeify uses one API token for DNS records of your domains (proxied through Cloudflare where it can), Cloudflare origin certificates, per-name SSL settings and DNS-01 certificates."
      submitLabel="Connect"
      submitDisabled={!token.trim()}
      onSubmit={async () => {
        setErrors({})
        try {
          const c = await api.post<CloudflareConnection>(connectionsPath(scope), {
            api_token: token.trim(),
            name: name.trim() || undefined,
            account_id: account.trim() || undefined,
          })
          await invalidate(connectionsPath(scope))
          const zones = c.zones.length
          notify.success(`Connected ${c.name}`, { description: zones === 1 ? "1 zone found." : `${zones} zones found.` })
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return false
        }
      }}
    >
      <ol className={styles.steps}>
        <li className={styles.step}>
          <p className={styles.stepTitle}>1. Create a token in Cloudflare</p>
          {t ? (
            <>
              <div className={styles.links}>
                <a className={buttonClass({ variant: "secondary", size: "sm" })} href={t.user_token_url} target="_blank" rel="noreferrer noopener">
                  Create token in Cloudflare
                  <ExternalLink aria-hidden="true" />
                </a>
                <a className="link" href={t.account_token_url} target="_blank" rel="noreferrer noopener">
                  Account-owned token instead
                </a>
              </div>
              <p className={styles.note}>The form opens with these permissions filled in.{t.permissions.some((p) => !p.prefilled) ? " Add any marked “add by hand”." : null} Pick the zones Kubeify may use, then create the token.</p>
              <ul className={styles.permissions} aria-label="Permissions the token needs">
                {t.permissions.map((p) => (
                  <li key={p.label} className={styles.permission}>
                    <span className="mono">{p.label}</span>
                    {p.prefilled ? null : <span className={styles.manual}>add by hand</span>}
                  </li>
                ))}
              </ul>
            </>
          ) : template.error ? (
            <LoadError error={template.error} onRetry={() => template.reload()} what="the token link" />
          ) : (
            <SkeletonLines lines={2} label="Loading…" />
          )}
        </li>
        <li className={styles.step}>
          <p className={styles.stepTitle}>2. Paste it here</p>
          <FormField label="API token" error={errors.api_token} description="Checked with Cloudflare right away, then encrypted. It is never shown again.">
            <TextInput type="password" autoComplete="off" value={token} onValueChange={(value: string) => setToken(value)} spellCheck={false} />
          </FormField>
          <FormField label="Name (optional)" error={errors.name} description="Defaults to the Cloudflare account’s name.">
            <TextInput value={name} onValueChange={(value: string) => setName(value)} placeholder="Cloudflare" />
          </FormField>
          {showAccount ? (
            <FormField label="Account ID (optional)" error={errors.account_id} description="Only for an account-owned token Kubeify can’t place on its own.">
              <TextInput mono value={account} onValueChange={(value: string) => setAccount(value)} spellCheck={false} />
            </FormField>
          ) : (
            <button type="button" className={`link ${styles.linkButton}`} onClick={() => setShowAccount(true)}>
              Account-owned token? Add its account ID
            </button>
          )}
        </li>
      </ol>
    </TaskDialog>
  )
}

function ReplaceTokenDialog({ scope, connection, onOpenChange }: { scope: CloudflareScope; connection: CloudflareConnection; onOpenChange: (open: boolean) => void }) {
  const [token, setToken] = useState("")
  const [errors, setErrors] = useState<Record<string, string>>({})
  return (
    <TaskDialog
      open
      onOpenChange={onOpenChange}
      title={`Replace the token of ${connection.name}`}
      description="The new token is checked with Cloudflare before it replaces the old one."
      submitLabel="Replace token"
      submitDisabled={!token.trim()}
      onSubmit={async () => {
        setErrors({})
        try {
          await api.patch(connectionPath(connection.id), { api_token: token.trim() })
          await invalidate(connectionsPath(scope))
          notify.success("Token replaced")
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return false
        }
      }}
    >
      <FormField label="New API token" error={errors.api_token}>
        <TextInput type="password" autoComplete="off" value={token} onValueChange={(value: string) => setToken(value)} spellCheck={false} />
      </FormField>
    </TaskDialog>
  )
}

function RenameDialog({ scope, connection, onOpenChange }: { scope: CloudflareScope; connection: CloudflareConnection; onOpenChange: (open: boolean) => void }) {
  const [name, setName] = useState(connection.name)
  const [errors, setErrors] = useState<Record<string, string>>({})
  return (
    <TaskDialog
      open
      onOpenChange={onOpenChange}
      title={`Rename ${connection.name}`}
      submitLabel="Save"
      submitDisabled={!name.trim() || name.trim() === connection.name}
      onSubmit={async () => {
        setErrors({})
        try {
          await api.patch(connectionPath(connection.id), { name: name.trim() })
          await invalidate(connectionsPath(scope))
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return false
        }
      }}
    >
      <FormField label="Name" error={errors.name}>
        <TextInput value={name} onValueChange={(value: string) => setName(value)} />
      </FormField>
    </TaskDialog>
  )
}

// ---------------------------------------------------------- connection

function ZoneGrants({ zone }: { zone: CloudflareZone }) {
  return (
    <span className={styles.grants}>
      {CAPABILITIES.map((c) => {
        const r = zone.capabilities?.[c.key]
        const grant: Grant = r?.grant ?? "unknown"
        return (
          <span key={c.key} className={styles.grant} title={r?.detail ?? undefined}>
            <StatusDot tone={grantTone(grant)} />
            {c.short} {GRANT_LABEL[grant]}
          </span>
        )
      })}
    </span>
  )
}

function ManageDnsSwitch({ scope, connection, canManage }: { scope: CloudflareScope; connection: CloudflareConnection; canManage: boolean }) {
  const [saving, setSaving] = useState(false)
  return (
    <SwitchField
      label="Manage DNS records"
      description="Kubeify creates and updates the records of your domains in these zones (proxied where Cloudflare can), with origin certificates and SSL Full (strict) per name. Turning it off keeps the records as they are."
      checked={connection.manage_dns}
      disabled={!canManage || saving}
      onCheckedChange={async (checked: boolean) => {
        setSaving(true)
        try {
          await api.patch(connectionPath(connection.id), { manage_dns: checked })
          await invalidate(connectionsPath(scope))
        } catch (caught) {
          notify.error("Couldn’t save", { description: errorMessage(caught) })
        } finally {
          setSaving(false)
        }
      }}
    />
  )
}

// Connections that don't manage DNS (carried over from a Cloudflare DNS provider, or created through the DNS provider API):
// one click lets Kubeify keep the records. "Not now" hides it in this browser only.
function dismissKey(id: string): string {
  return `kubeify.cloudflare.manage-dns-prompt.${id}`
}

function readDismissed(id: string): boolean {
  try {
    return window.localStorage.getItem(dismissKey(id)) === "1"
  } catch {
    return false
  }
}

function ManageDnsPrompt({ scope, connection }: { scope: CloudflareScope; connection: CloudflareConnection }) {
  const [saving, setSaving] = useState(false)
  const [dismissed, setDismissed] = useState(() => readDismissed(connection.id))
  if (dismissed) return null
  const enable = async () => {
    setSaving(true)
    try {
      await api.patch(connectionPath(connection.id), { manage_dns: true })
      await invalidate(connectionsPath(scope))
      notify.success("Kubeify manages DNS records now", { description: "Check the DNS status for progress or missing permissions." })
    } catch (caught) {
      notify.error("Couldn’t turn it on", { description: errorMessage(caught) })
    } finally {
      setSaving(false)
    }
  }
  const dismiss = () => {
    try {
      window.localStorage.setItem(dismissKey(connection.id), "1")
    } catch {
      // Private windows: hidden until the page reloads.
    }
    setDismissed(true)
  }
  return (
    <Notice
      tone="pending"
      title="Let Kubeify manage DNS records for these zones"
      action={
        <span className={styles.actions}>
          <Button size="sm" variant="primary" onClick={() => void enable()} disabled={saving}>
            {saving ? "Turning on…" : "Manage DNS records"}
          </Button>
          <Button size="sm" variant="ghost" onClick={dismiss} disabled={saving}>
            Not now
          </Button>
        </span>
      }
    >
      Kubeify then creates and updates your domains’ records in these zones itself: proxied through Cloudflare where it can, with a Cloudflare origin certificate
      and SSL Full (strict) per name. Records Kubeify didn’t create are never changed without your say.
    </Notice>
  )
}

// Organizations' domains Kubeify no longer manages through the instance's connection (the instance has several orgs now).
function OrgNamesNotices({ scope, notices }: { scope: CloudflareScope; notices: OrgNamesNotice[] }) {
  if (notices.length === 0) return null
  return (
    <>
      {notices.map((n) => (
        <Notice key={n.org_id} tone="warning" title={scope.kind === "org" ? "Connect your own Cloudflare token" : `${n.org_name} needs its own Cloudflare token`}>
          {scope.kind === "org"
            ? `${n.count === 1 ? "Your domain" : `${n.count} of your domains`} (${n.hostnames.slice(0, 3).join(", ")}${n.count > 3 ? ", …" : ""}) ${n.count === 1 ? "is" : "are"} in Cloudflare zones only the instance’s connection holds. Since this instance has several organizations, Kubeify no longer keeps those records through it; they stay at Cloudflare as they are. Connect a token for those zones here.`
            : n.message}
        </Notice>
      ))}
    </>
  )
}

function ConnectionView({ scope, connection, canManage }: { scope: CloudflareScope; connection: CloudflareConnection; canManage: boolean }) {
  const [checking, setChecking] = useState(false)
  const [dialog, setDialog] = useState<"token" | "rename" | "delete" | null>(null)
  // What Kubeify still keeps at Cloudflare through the connection (a refused disconnect): disconnecting anyway leaves
  // it there. Its own state, not `dialog`: the first dialog closes (and resets `dialog`) after its action returns.
  const [leftBehind, setLeftBehind] = useState<LeftBehind | null>(null)
  const c = connection
  const check = async () => {
    setChecking(true)
    try {
      const r = await api.post<CloudflareConnection>(`${connectionPath(c.id)}/check`)
      await invalidate(connectionsPath(scope))
      if (r.status === "ok") notify.success(`${c.name} works`, { description: "Every permission on every zone." })
      else if (r.status === "limited") notify.success(`${c.name} works`, { description: "Some permissions are missing; see below." })
      else notify.error(`${c.name} failed the check`, { description: r.status_message ?? undefined })
    } catch (caught) {
      notify.error("Couldn’t check the connection", { description: errorMessage(caught) })
    } finally {
      setChecking(false)
    }
  }
  const zones = c.zones.length
  return (
    <Section
      id={`cloudflare-${c.id}`}
      title={c.name}
      description={c.org_id ? undefined : "Instance"}
      actions={
        canManage ? (
          <span className={styles.actions}>
            <Button size="sm" onClick={() => void check()} disabled={checking}>
              {checking ? "Checking…" : "Check now"}
            </Button>
            <ActionMenu
              label={`Actions for ${c.name}`}
              items={[
                { id: "token", label: "Replace token", onSelect: () => setDialog("token") },
                { id: "rename", label: "Rename", onSelect: () => setDialog("rename") },
                { id: "delete", label: "Disconnect", danger: true, separated: true, onSelect: () => setDialog("delete") },
              ]}
            />
          </span>
        ) : undefined
      }
    >
      <div className={styles.connection}>
        {c.status === "failed" || c.status === "error" ? (
          <Notice tone={c.status === "failed" ? "danger" : "warning"} title={connectionLabel(c)}>
            {c.status_message ?? "Kubeify checks again daily."} {c.status === "failed" ? "Create a new token in Cloudflare and replace it here." : null}
          </Notice>
        ) : null}
        {c.migrated_from_dns_provider ? (
          <Notice title="Carried over from your Cloudflare DNS provider">
            Its token and zones moved here; certificates that used it keep working. Check it once to see its zones and permissions.
          </Notice>
        ) : null}
        {canManage && !c.manage_dns && c.status !== "failed" ? <ManageDnsPrompt scope={scope} connection={c} /> : null}
        <ManageDnsSwitch scope={scope} connection={c} canManage={canManage} />
        <DetailList
          label={`About ${c.name}`}
          columns={2}
          items={[
            { term: "Status", value: <Status tone={connectionTone(c.status)} label={connectionLabel(c)} /> },
            { term: "Last checked", value: c.last_check_at ? formatRelative(c.last_check_at) : "Never" },
            { term: "Token", value: c.token_kind === "account" ? "Account-owned" : c.token_kind === "user" ? "User-owned" : "—" },
            { term: "Expires", value: c.token_expires_at ? formatDate(c.token_expires_at) : "Never" },
            { term: "Accounts", value: c.accounts.map((a) => a.name || a.id).join(", ") || "—" },
            { term: "Zones", value: String(zones) },
          ]}
        />
        {c.status !== "unchecked" && c.status !== "failed" ? (
          <DataTable<CapabilitySummary>
            label={`What ${c.name} can do`}
            rows={c.capabilities}
            rowKey={(row) => row.capability}
            columns={[
              { key: "label", header: "Capability", cell: (row) => <StackedCell primary={row.label} secondary={row.unlocks} /> },
              { key: "status", header: "Status", cell: (row) => <Status tone={summaryTone(row)} label={summaryLabel(row, zones)} /> },
              { key: "permission", header: "Token permission", hideOnNarrow: true, muted: true, cell: (row) => <span className="mono">{row.permission}</span> },
            ]}
          />
        ) : null}
        {zones > 0 ? (
          <DataTable<CloudflareZone>
            label={`Zones of ${c.name}`}
            rows={c.zones}
            rowKey={(row) => row.id || row.name}
            columns={[
              { key: "name", header: "Zone", cell: (row) => <StackedCell primary={row.name} secondary={[row.account_name, row.plan].filter(Boolean).join(" · ") || undefined} /> },
              { key: "grants", header: "Permissions", cell: (row) => <ZoneGrants zone={row} /> },
            ]}
          />
        ) : null}
      </div>
      {dialog === "token" ? <ReplaceTokenDialog scope={scope} connection={c} onOpenChange={(open) => !open && setDialog(null)} /> : null}
      {dialog === "rename" ? <RenameDialog scope={scope} connection={c} onOpenChange={(open) => !open && setDialog(null)} /> : null}
      {dialog === "delete" ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => !open && setDialog(null)}
          resourceName={c.name}
          resourceKind="Cloudflare connection"
          actionLabel="Disconnect"
          consequences={[
            "Its token is erased.",
            "DNS records Kubeify created stay at Cloudflare as they are; Kubeify stops updating them.",
            "Wildcard certificates of its zones fail to renew until another connection or DNS provider holds the zone.",
          ]}
          errorContent={(caught) => (isReason(caught, "customer_domains_in_use") ? <CustomerDomainsInUse caught={caught} /> : null)}
          onConfirm={async () => {
            try {
              await api.delete(connectionPath(c.id), { confirm: c.name })
            } catch (caught) {
              // Kubeify's objects, with customer domains whose removal can no longer succeed (the token refused, the
              // zone gone) among them or not: only the owner's explicit choice leaves them. Customer domains still being
              // removed (`customer_domains_remain`) are never left: that error is shown as is.
              if (!isReason(caught, "cloudflare_objects", "customer_domains_stuck")) throw caught
              setLeftBehind(leftBehindFrom(caught, "customer_domains_stuck"))
              return
            }
            await invalidate(connectionsPath(scope))
            setDialog(null)
          }}
        />
      ) : null}
      {leftBehind ? (
        <LeaveAtCloudflareConfirm
          left={leftBehind}
          title={
            <>
              Disconnect <span translate="no">{c.name}</span> anyway?
            </>
          }
          description="Kubeify still keeps these at Cloudflare through this connection. Without its token nothing can clean them up later:"
          resourceName={c.name}
          resourceKind="Cloudflare connection"
          actionLabel="Disconnect anyway"
          onClose={() => setLeftBehind(null)}
          onConfirm={async () => {
            await api.delete(connectionPath(c.id), { confirm: c.name, leave_at_cloudflare: true })
            await invalidate(connectionsPath(scope))
            setLeftBehind(null)
          }}
        />
      ) : null}
    </Section>
  )
}

// A refused disconnect while resources use the connection for customer domains: the refusal's `resources`, each
// linked to its Domains tab, where customer domains are turned off. Falls back to the detail text without them.
function CustomerDomainsInUse({ caught }: { caught: unknown }) {
  const resources = caught instanceof ApiError ? resourcesInUse(caught.problem.resources) : []
  if (!resources.length) return <p className={styles.inUseLead}>{errorMessage(caught)}</p>
  return (
    <div className={styles.inUse}>
      <p className={styles.inUseLead}>Customer domains use this connection. Turn them off in {resources.length === 1 ? "this resource" : "these resources"} first:</p>
      <ul className={styles.inUseList}>
        {resources.map((r) => (
          <li key={r.id}>
            <Link className="link" href={resourceHref(r.id, "domains")} translate="no">
              {r.name}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  )
}

function Connections({ scope, canManage }: { scope: CloudflareScope; canManage: boolean }) {
  const list = useApi<CloudflareConnectionList>(connectionsPath(scope))
  const [connecting, setConnecting] = useState(false)
  const items = list.data?.items ?? []
  return (
    <>
      <OrgNamesNotices scope={scope} notices={list.data?.org_names_unmanaged ?? []} />
      {list.error && !list.data ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="Cloudflare connections" />
      ) : !list.data ? (
        <SkeletonLines lines={3} label="Loading Cloudflare connections…" />
      ) : items.length === 0 ? (
        <EmptyState
          id={`cloudflare-empty-${scope.kind}`}
          title="Cloudflare isn’t connected"
          action={canManage ? { label: "Connect Cloudflare", onAction: () => setConnecting(true) } : { label: "Connect Cloudflare", unavailableReason: "Ask an owner or admin to connect it." }}
        >
          One token lets Kubeify keep your domains’ DNS records at Cloudflare, proxy them, give your servers Cloudflare origin certificates and validate wildcard
          certificates.
        </EmptyState>
      ) : (
        <div className={styles.page}>
          {canManage ? (
            <div>
              <Button size="sm" onClick={() => setConnecting(true)}>
                <Plus aria-hidden="true" />
                Connect another token
              </Button>
            </div>
          ) : null}
          {items.map((c) => (
            <ConnectionView key={c.id} scope={scope} connection={c} canManage={canManage} />
          ))}
          <ManagedDns scope={scope} />
        </div>
      )}
      {connecting ? <ConnectDialog scope={scope} open onOpenChange={(open) => setConnecting(open)} /> : null}
    </>
  )
}

// -------------------------------------------------------------- screens

export function OrgCloudflareScreen() {
  const { org } = useWorkspace()
  const perms = usePermissions({ orgId: org?.id })
  const canManage = perms.can("provider:manage")
  return (
    <>
      <PageHeader title="Cloudflare" trail={trail} />
      <SettingsBody>
        {!org ? (
          <SkeletonLines lines={4} label="Loading…" />
        ) : canManage ? (
          <Connections scope={{ kind: "org", orgId: org.id }} canManage />
        ) : (
          <Notice title="Only owners and admins can see this.">Cloudflare connections hold API tokens; managing them needs the provider:manage permission.</Notice>
        )}
      </SettingsBody>
    </>
  )
}

export function InstanceCloudflareScreen() {
  return (
    <>
      <PageHeader title="Cloudflare" trail={trail} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <Connections scope={{ kind: "instance" }} canManage />
          <p className={styles.note}>
            While this instance has a single organization, these connections also keep that organization’s domains (records, origin certificates, SSL rules and
            wildcard certificates). Once a second organization exists, each organization connects its own token.
          </p>
          <p className={styles.note}>
            To hide your servers’ addresses behind Cloudflare’s proxy and let only Cloudflare reach ports 80 and 443, see{" "}
            <Link className="link" href={"/settings/instance/domains#cloudflare" as Route}>
              Panel and generated domains → Cloudflare
            </Link>
            .
          </p>
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}
