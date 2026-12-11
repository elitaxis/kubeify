"use client"

// Managed DNS records at Cloudflare (decision n78): the names Kubeify keeps a record for, their state, the zones'
// per-host SSL rules and Authenticated Origin Pulls, and (instance) the proxy of the panel domain, the ingress host
// name and the generated names' wildcard.

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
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
  return <Status tone={tone} label={label} detail={name.detail ?? undefined} />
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
          await api.post(path, { hostname: name.hostname })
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
          cell: (z) => <Status tone={zoneTone(z.authenticated_origin_pulls)} label={AOP_LABEL[z.authenticated_origin_pulls] ?? z.authenticated_origin_pulls} detail={z.authenticated_origin_pulls_detail ?? undefined} />,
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
      {field("ingress", "Ingress host name", "Automatic: DNS only, so names outside Cloudflare can point at it. Proxied hides the servers’ addresses.")}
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
            origin certificate and SSL Full (strict) for that name only; the zone’s own settings stay as they are. Records Kubeify didn’t create are never
            changed unless you take them over.
          </p>
          {data.data.names.some((n) => n.state === "missing_permission") ? (
            <Notice tone="warning" title="A permission is missing">
              Some names can’t be fully managed; each says which token permission to add. Replace the token with one that has it, then check the connection.
            </Notice>
          ) : null}
          {"panel" in data.data ? <InstanceProxy data={data.data} /> : null}
          <Names names={data.data.names} onChanged={reload} />
          <Zones zones={data.data.zones} />
        </div>
      )}
    </Section>
  )
}
