"use client"

// Managed DNS records at Cloudflare (decision n78): the names Kubeify keeps a record for, their state, the zones'
// per-host SSL rules and Authenticated Origin Pulls, and (instance) the proxy of the panel domain, the ingress host
// name and the generated names' wildcard.

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { ConfirmDialog } from "@/components/ui/dialog"
import { FormField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { invalidate, useApi } from "@/lib/data"
import styles from "./cloudflare.module.css"
import {
  NAME_KIND_LABEL,
  ORIGIN_PULL_LABEL,
  PROXY_OPTIONS,
  managedDnsPath,
  managedNameLabel,
  type CloudflareDnsName,
  type CloudflareScope,
  type CloudflareZoneState,
  type InstanceCloudflareDns,
  type OrgCloudflareDns,
  type ProxyChoice,
} from "./types"

export function ManagedNameStatus({ name }: { name: CloudflareDnsName }) {
  const { tone, label } = managedNameLabel(name)
  const detail = [name.detail, name.warning].filter(Boolean).join(" ")
  return <Status tone={name.warning && tone === "success" ? "warning" : tone} label={label} detail={detail || undefined} />
}

// Records at the name: "A 203.0.113.10 (proxied)".
export function recordsText(records: CloudflareDnsName["records"]): string {
  return records.map((r) => `${r.type} ${r.content}${r.proxied ? " (proxied)" : ""}`).join(", ")
}

// Takes over the records at a name that Kubeify didn't create (audited): through the domain for an org's name, the
// instance endpoint for the instance's own.
export function TakeOverButton({ name, onDone }: { name: CloudflareDnsName; onDone?: () => Promise<void> | void }) {
  const [busy, setBusy] = useState(false)
  const path = name.domain_id ? `/domains/${name.domain_id}/cloudflare/take-over` : "/instance/cloudflare/dns/take-over"
  return (
    <Button
      size="sm"
      disabled={busy}
      aria-busy={busy || undefined}
      onClick={async () => {
        setBusy(true)
        try {
          // Exactly the records shown: one-shot, records added later stay a conflict.
          const ids = name.conflicts.map((r) => r.id).filter((id): id is string => Boolean(id))
          await api.post(path, { hostname: name.hostname, ...(ids.length ? { record_ids: ids } : {}) })
          notify.success(`Kubeify manages ${name.hostname} now`, { description: "Its records point at Kubeify within seconds." })
          await onDone?.()
        } catch (caught) {
          notify.error("Couldn’t take the records over", { description: errorMessage(caught) })
        } finally {
          setBusy(false)
        }
      }}
    >
      Take over records
    </Button>
  )
}

function zoneTone(state: string): Tone {
  if (state === "on" || state === "ok") return "success"
  if (state === "denied" || state === "missing_permission" || state === "error") return "warning"
  return "idle"
}

const AOP_LABEL: Record<string, string> = { on: "On", off: "Off", denied: "Permission missing", error: "Couldn’t turn on", unknown: "Not checked yet" }
const RULES_LABEL: Record<string, string> = { ok: "In place", none: "None needed", missing_permission: "Permission missing", error: "Couldn’t update" }

function Zones({ zones }: { zones: readonly CloudflareZoneState[] }) {
  if (zones.length === 0) return null
  return (
    <DataTable<CloudflareZoneState>
      label="Zones Kubeify works in"
      rows={zones}
      rowKey={(z) => z.zone}
      columns={[
        { key: "zone", header: "Zone", cell: (z) => <StackedCell primary={z.zone} secondary={z.ssl_mode ? `Zone SSL mode: ${z.ssl_mode}` : undefined} /> },
        {
          key: "rules",
          header: "SSL Full (strict) per name",
          cell: (z) => (
            <Status
              tone={zoneTone(z.ssl_rules)}
              label={`${RULES_LABEL[z.ssl_rules] ?? z.ssl_rules}${z.ssl_rule_hosts.length ? ` · ${z.ssl_rule_hosts.length} ${z.ssl_rule_hosts.length === 1 ? "name" : "names"}` : ""}`}
              detail={z.ssl_rules_detail ?? undefined}
            />
          ),
        },
        {
          key: "aop",
          header: "Authenticated origin pulls",
          hideOnNarrow: true,
          cell: (z) =>
            z.origin_pull_certificate === "own" ? (
              <Status tone="success" label={ORIGIN_PULL_LABEL.own} detail={z.authenticated_origin_pulls_detail ?? undefined} />
            ) : (
              <Status
                tone={z.origin_pull_certificate === "shared" ? "warning" : zoneTone(z.authenticated_origin_pulls)}
                label={z.origin_pull_certificate === "shared" ? ORIGIN_PULL_LABEL.shared : (AOP_LABEL[z.authenticated_origin_pulls] ?? z.authenticated_origin_pulls)}
                detail={z.authenticated_origin_pulls_detail ?? undefined}
              />
            ),
        },
      ]}
    />
  )
}

function Names({ names, onChanged }: { names: readonly CloudflareDnsName[]; onChanged: () => Promise<void> }) {
  if (names.length === 0) return <p className={styles.note}>No names yet. Domains in a connected zone get their record within seconds of being added.</p>
  return (
    <DataTable<CloudflareDnsName>
      label="Names Kubeify manages at Cloudflare"
      rows={names}
      rowKey={(n) => n.hostname}
      columns={[
        { key: "name", header: "Name", cell: (n) => <StackedCell primary={<span className="mono">{n.hostname}</span>} secondary={NAME_KIND_LABEL[n.kind] ?? n.kind} /> },
        { key: "state", header: "State", cell: (n) => <ManagedNameStatus name={n} /> },
        { key: "records", header: "Records", hideOnNarrow: true, muted: true, cell: (n) => <span className="mono">{recordsText(n.conflicts.length ? n.conflicts : n.records) || "—"}</span> },
        { key: "action", header: "", align: "end", cell: (n) => (n.state === "conflict" ? <TakeOverButton name={n} onDone={onChanged} /> : null) },
      ]}
    />
  )
}

function InstanceProxy({ data }: { data: InstanceCloudflareDns }) {
  const [saving, setSaving] = useState<string | null>(null)
  const save = async (field: "panel" | "ingress" | "base", value: ProxyChoice) => {
    setSaving(field)
    try {
      await api.put("/instance/cloudflare/dns", { [field]: value })
      await invalidate("/instance/cloudflare/dns")
    } catch (caught) {
      notify.error("Couldn’t save", { description: errorMessage(caught) })
    } finally {
      setSaving(null)
    }
  }
  const field = (key: "panel" | "ingress" | "base", label: string, description: string) => (
    <FormField label={label} description={description}>
      <SelectInput aria-label={label} options={PROXY_OPTIONS} value={data[key]} disabled={saving !== null} onValueChange={(next) => next && void save(key, next as ProxyChoice)} />
    </FormField>
  )
  return (
    <div className={styles.connection}>
      {field("panel", "Panel domain", "Automatic: proxied when Cloudflare’s free certificate covers the name.")}
      {field("base", "Generated names", "The wildcard record every generated name uses (with route from any server).")}
      {field(
        "ingress",
        "Ingress host name",
        "Automatic: DNS only, so names outside Cloudflare can point at it (it lists the servers’ addresses; Kubeify’s proxied names never point through it). Proxied hides them, but names outside your Cloudflare account that CNAME to it stop working.",
      )}
    </div>
  )
}

// Every conflict of one zone (through one connection) taken over at once, after listing them (audited per name).
function BulkTakeOver({ names, onDone }: { names: readonly CloudflareDnsName[]; onDone: () => Promise<void> }) {
  const [open, setOpen] = useState<string | null>(null)
  const groups = new Map<string, CloudflareDnsName[]>()
  for (const n of names) {
    if (n.state !== "conflict") continue
    const key = `${n.connection_id} ${n.zone}`
    groups.set(key, [...(groups.get(key) ?? []), n])
  }
  if ([...groups.values()].every((g) => g.length < 2)) return null
  return (
    <div className={styles.connection}>
      {[...groups.entries()]
        .filter(([, g]) => g.length > 1)
        .map(([key, group]) => {
          const first = group[0]
          if (!first) return null
          return (
            <div key={key}>
              <Notice tone="warning" title={`${group.length} names in ${first.zone} have records Kubeify didn’t create`}>
                <Button size="sm" onClick={() => setOpen(key)}>
                  Take over all in {first.zone}…
                </Button>
              </Notice>
              <ConfirmDialog
                open={open === key}
                onOpenChange={(next) => !next && setOpen(null)}
                title={`Take over ${group.length} names in ${first.zone}?`}
                description="Kubeify rewrites these records to point at your servers (once; records added later stay untouched). A proxied record stays proxied."
                confirmLabel="Take over all"
                onConfirm={async () => {
                  await api.post(`/cloudflare-connections/${first.connection_id}/take-over`, { zone: first.zone, hostnames: group.map((n) => n.hostname) })
                  notify.success(`Kubeify manages ${group.length} more names`, { description: "Their records point at Kubeify within seconds." })
                  await onDone()
                }}
              >
                <ul className={styles.note}>
                  {group.map((n) => (
                    <li key={n.hostname}>
                      <span className="mono">{n.hostname}</span>: <span className="mono">{recordsText(n.conflicts)}</span>
                    </li>
                  ))}
                </ul>
              </ConfirmDialog>
            </div>
          )
        })}
    </div>
  )
}

// The managed names of a scope (org or instance), shown under its Cloudflare connections.
export function ManagedDns({ scope }: { scope: CloudflareScope }) {
  const path = managedDnsPath(scope)
  const data = useApi<InstanceCloudflareDns | OrgCloudflareDns>(path)
  const reload = async () => {
    await invalidate(path)
  }
  return (
    <Section id="cloudflare-dns" title="DNS records Kubeify manages">
      {data.error && !data.data ? (
        <LoadError error={data.error} onRetry={() => data.reload()} what="managed DNS records" />
      ) : !data.data ? (
        <SkeletonLines lines={3} label="Loading managed records…" />
      ) : (
        <div className={styles.connection}>
          <p className={styles.note}>
            For every name in a connected zone, Kubeify keeps a DNS record pointing at your servers. Names Cloudflare can proxy get the orange cloud, a Cloudflare
            origin certificate and SSL Full (strict) for that name only; the zone’s own settings stay as they are. Such a name is published only once it is ready,
            already proxied, so your servers’ addresses never appear in DNS. Existing records that already point at your servers are adopted as they are; other
            records Kubeify didn’t create are never changed unless you take them over.
          </p>
          {data.data.names.some((n) => n.state === "missing_permission") ? (
            <Notice tone="warning" title="A permission is missing">
              Some names can’t be fully managed; each says which token permission to add. Replace the token with one that has it, then check the connection.
            </Notice>
          ) : null}
          {"panel" in data.data ? <InstanceProxy data={data.data} /> : null}
          <BulkTakeOver names={data.data.names} onDone={reload} />
          <Names names={data.data.names} onChanged={reload} />
          <Zones zones={data.data.zones} />
        </div>
      )}
    </Section>
  )
}
