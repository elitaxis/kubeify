"use client"

// Managed DNS records at Cloudflare (decision n78): the names Kubeify keeps a record for, their state, the zones'
// per-host SSL rules and Authenticated Origin Pulls, and (instance) the proxy of the dashboard address, the shared
// address and the generated addresses' wildcard.

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { ConfirmDialog, DestructiveConfirm } from "@/components/ui/dialog"
import { Disclosure } from "@/components/ui/disclosure"
import { FormField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import type { Tone } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { invalidate, useApi } from "@/lib/data"
import styles from "./cloudflare.module.css"
import { sentenceStart } from "./text"
import { StatusWithReason, WrappingStatus } from "./wrapping-status"
import {
  NAME_KIND_LABEL,
  ORIGIN_PULL_LABEL,
  PROXY_OPTIONS,
  managedDnsPath,
  managedNameLabel,
  type CloudflareDnsName,
  type CloudflareFallbackReview,
  type CloudflareScope,
  type CloudflareZoneState,
  type InstanceCloudflareDns,
  type OrgCloudflareDns,
  type ProxyChoice,
} from "./types"

// A managed name's state, with why in full under it (`brief`: the state alone, for a phone's narrow column).
export function ManagedNameStatus({ name, brief = false }: { name: CloudflareDnsName; brief?: boolean }) {
  const { tone, label } = managedNameLabel(name)
  const reason = [name.detail, name.warning].filter(Boolean).map(sentenceStart).join(" ")
  return <StatusWithReason tone={name.warning && tone === "success" ? "warning" : tone} label={label} reason={brief ? undefined : reason || undefined} />
}

// Records at the name: "A 203.0.113.10 (proxied)".
export function recordsText(records: CloudflareDnsName["records"]): string {
  return records.map((r) => `${r.type} ${r.content}${r.proxied ? " (proxied)" : ""}`).join(", ")
}

// One record per line in a table cell: an address or a target is never broken in the middle.
function RecordLines({ records }: { records: CloudflareDnsName["records"] }) {
  if (records.length === 0) return <span>—</span>
  return (
    <span className={`mono ${styles.records}`}>
      {records.map((r, i) => (
        <span key={r.id ?? `${r.type}-${r.content}-${i}`}>{recordsText([r])}</span>
      ))}
    </span>
  )
}

// Takes over the records at a name that Kubeify didn't create (audited): through the domain for an org's name, the
// instance endpoint for the instance's own.
export function TakeOverButton({ name, onDone }: { name: CloudflareDnsName; onDone?: () => Promise<void> | void }) {
  const [busy, setBusy] = useState(false)
  const path = name.domain_id ? `/domains/${name.domain_id}/cloudflare/take-over` : "/instance/cloudflare/dns/take-over"
  return (
    <Button
      size="sm"
      pending={busy}
      onClick={async () => {
        setBusy(true)
        try {
          // Exactly the records shown: one-shot, records added later stay a conflict. If they changed meanwhile, the
          // server refuses (409) and the list is shown again.
          const ids = name.conflicts.map((r) => r.id).filter((id): id is string => Boolean(id))
          await api.post(path, { hostname: name.hostname, record_ids: ids })
          notify.success(`Taking over the records for ${name.hostname}`, { description: "Check the DNS status for progress or missing permissions." })
          await onDone?.()
        } catch (caught) {
          notify.error("Couldn’t take the records over", { description: errorMessage(caught) })
          await onDone?.()
        } finally {
          setBusy(false)
        }
      }}
    >
      Take over records
    </Button>
  )
}

// Lets the automatic proxy apply to names whose DNS-only records Kubeify adopted (they stay DNS only until switched).
export function ProxyAdoptedButton({ name, onDone }: { name: CloudflareDnsName; onDone?: () => Promise<void> | void }) {
  const [busy, setBusy] = useState(false)
  return (
    <Button
      size="sm"
      variant="secondary"
      pending={busy}
      onClick={async () => {
        setBusy(true)
        try {
          await api.post(`/cloudflare-connections/${name.connection_id}/proxy-adopted`, { hostnames: [name.hostname] })
          notify.success(`${name.hostname} now follows the automatic setting`, {
            description: "It goes through Cloudflare once Cloudflare checks your servers’ certificate for it.",
          })
          await onDone?.()
        } catch (caught) {
          notify.error("Couldn’t switch it to Cloudflare", { description: errorMessage(caught) })
        } finally {
          setBusy(false)
        }
      }}
    >
      Send through Cloudflare
    </Button>
  )
}

// Names under an explicit wildcard route that Kubeify doesn't manage and nobody accepted yet. Before the rule is
// applied they block it; once it is live, Kubeify keeps it and only asks (it never drops Full (strict) from a live site).
export function unapprovedOverlap(name: CloudflareDnsName): string[] {
  return name.wildcard_overlap.filter((h) => !name.wildcard_approved.includes(h))
}

// An explicit wildcard route's SSL rule would also cover names Kubeify doesn't manage: applied only once accepted.
export function WildcardRuleButton({ name, onDone }: { name: CloudflareDnsName; onDone?: () => Promise<void> | void }) {
  const [open, setOpen] = useState(false)
  if (!name.domain_id || unapprovedOverlap(name).length === 0) return null
  return (
    <>
      <Button size="sm" variant="secondary" onClick={() => setOpen(true)}>
        Apply anyway…
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={`Apply SSL Full (strict) to every name under ${name.hostname.slice(2)}?`}
        description="Cloudflare’s wildcard rule also covers these names, which Kubeify doesn’t manage: Cloudflare will check their origin’s certificate strictly too. Names that appear there later need your approval again."
        confirmLabel="Apply anyway"
        onConfirm={async () => {
          await api.post(`/domains/${name.domain_id}/cloudflare/wildcard-rule`, { hostname: name.hostname, names: name.wildcard_overlap })
          notify.success("The SSL rule follows within seconds")
          await onDone?.()
        }}
      >
        <ul className={styles.note}>
          {name.wildcard_overlap.map((h) => (
            <li key={h} className="mono">
              {h}
            </li>
          ))}
        </ul>
      </ConfirmDialog>
    </>
  )
}

// Someone else's per-hostname origin-pull certificate on a name Kubeify proxies: its servers require no client
// certificate for it until that association goes or Kubeify takes it over (explicit, audited).
export function OriginPullTakeOverButton({ name, onDone }: { name: CloudflareDnsName; onDone?: () => Promise<void> | void }) {
  const certificate = name.foreign_origin_pull_certificate
  if (!name.domain_id || !name.trust_conflict || !certificate) return null
  return (
    <DestructiveConfirm
      resourceName={name.hostname}
      resourceKind="name"
      actionLabel="Replace the origin-pull certificate of"
      triggerLabel="Take over origin pulls…"
      triggerSize="sm"
      description={`Kubeify replaces the association of ${name.hostname} with the client certificate ${certificate} at Cloudflare by its own:`}
      consequences={[
        "Cloudflare then presents Kubeify’s certificate for this name, and your servers require it again.",
        "Whoever uploaded the other certificate loses it for this name (it stays in Cloudflare for their other names).",
        "If the association changes before Kubeify gets to it, nothing is replaced and you are asked again.",
      ]}
      onConfirm={async () => {
        await api.post(`/domains/${name.domain_id}/cloudflare/origin-pull-take-over`, { hostname: name.hostname, certificate_id: certificate })
        notify.success("Kubeify replaces the association within seconds")
        await onDone?.()
      }}
    />
  )
}

// The one-click fix for names blocked without a way to Full (strict): the zone's own SSL mode (every site in it).
function ZoneStrictButton({ zone, onDone }: { zone: CloudflareZoneState; onDone: () => Promise<void> }) {
  return (
    <DestructiveConfirm
      resourceName={zone.zone}
      resourceKind="zone"
      actionLabel="Set SSL to Full (strict) for"
      triggerLabel="Set zone SSL to Full (strict)…"
      triggerSize="sm"
      description="This changes the zone’s own SSL mode at Cloudflare:"
      consequences={[
        "Every site in this zone, including ones Kubeify doesn’t manage, must then present a certificate Cloudflare trusts (a valid public or Cloudflare origin certificate), or visitors get error 526.",
        "Kubeify’s waiting names are published through Cloudflare once their origin certificate has reached your servers.",
        "It counts for Kubeify’s names only while the token can read the zone’s Configuration Rules (“Zone → Config Rules → Read”), so Kubeify can verify no rule overrides it.",
        "The alternative: add “Zone → Config Rules → Edit” to the token, so Kubeify sets Full (strict) for its own names only.",
      ]}
      onConfirm={async () => {
        await api.post(`/cloudflare-connections/${zone.connection_id}/zones/${zone.zone_id}/ssl-strict`, { confirm: zone.zone })
        notify.success(`${zone.zone} uses SSL Full (strict) now`)
        await onDone()
      }}
    />
  )
}

// A customer domains fallback origin Kubeify can't prove it set (its answer was lost; someone may have set the same one since):
// never removed by Kubeify on its own, so the owner says whose it is.
function FallbackReviews({ reviews, onDone }: { reviews: readonly CloudflareFallbackReview[]; onDone: () => Promise<void> }) {
  const [open, setOpen] = useState<string | null>(null)
  if (reviews.length === 0) return null
  return (
    <>
      {reviews.map((r) => {
        const key = `${r.connection_id}-${r.zone_id}`
        const decide = async (decision: "ours" | "not_ours") => {
          await api.post(`/cloudflare-connections/${r.connection_id}/zones/${r.zone_id}/fallback-origin`, { decision, fallback_origin: r.fallback_origin })
          announce(decision === "ours" ? `Fallback origin of ${r.zone_name} removed` : `Kubeify forgot the fallback origin of ${r.zone_name}`)
          await onDone()
        }
        return (
          <Notice key={key} tone="warning" title={`Fallback origin of ${r.zone_name} needs your review`}>
            <p>
              No app uses customer domains in {r.zone_name} any more, but its fallback origin still names Kubeify’s record{" "}
              <span className="mono">{r.fallback_origin}</span>. Kubeify can’t tell whether it set this itself or someone set the same one since, so it leaves the setting
              and the record in place until you decide.
            </p>
            <div className={styles.actions}>
              <Button size="sm" variant="secondary" onClick={() => setOpen(`${key}-ours`)}>
                Ours: remove it…
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setOpen(`${key}-not`)}>
                Not ours: forget it…
              </Button>
            </div>
            <ConfirmDialog
              open={open === `${key}-ours`}
              onOpenChange={(next) => !next && setOpen(null)}
              tone="danger"
              title={`Remove the fallback origin of ${r.zone_name}?`}
              description={`Kubeify removes the fallback origin at Cloudflare (only while it still names ${r.fallback_origin}), then its DNS record. Customer domains anyone else serves through this zone’s fallback origin stop working.`}
              confirmLabel="Remove it"
              onConfirm={() => decide("ours")}
            />
            <ConfirmDialog
              open={open === `${key}-not`}
              onOpenChange={(next) => !next && setOpen(null)}
              title={`Forget the fallback origin of ${r.zone_name}?`}
              description={`The fallback origin and the record ${r.fallback_origin} stay at Cloudflare as they are; Kubeify stops tracking them. Remove them in Cloudflare yourself when nothing needs them.`}
              confirmLabel="Forget it"
              onConfirm={() => decide("not_ours")}
            />
          </Notice>
        )
      })}
    </>
  )
}

function zoneTone(state: string): Tone {
  if (state === "on" || state === "ok") return "success"
  if (state === "denied" || state === "missing_permission" || state === "error") return "warning"
  return "idle"
}

const AOP_LABEL: Record<string, string> = { on: "On", off: "Off", denied: "Permission missing", error: "Couldn’t turn on", unknown: "Not checked yet" }
const RULES_LABEL: Record<string, string> = { ok: "In place", none: "None needed", missing_permission: "Permission missing", error: "Couldn’t update" }

function Zones({ zones, onChanged }: { zones: readonly CloudflareZoneState[]; onChanged: () => Promise<void> }) {
  if (zones.length === 0) return null
  const blocked = zones.filter((z) => z.strict_blocked)
  const inactive = zones.filter((z) => z.zone_status && z.zone_status !== "active")
  return (
    <>
      {blocked.map((z) => (
        <Notice key={`strict-${z.connection_id}-${z.zone}`} tone="warning" title={`Names in ${z.zone} aren’t published`}>
          <p>
            Kubeify publishes a name through Cloudflare only once Cloudflare checks your servers’ certificate for it (SSL Full (strict)). This token can’t write
            Configuration Rules and the zone’s SSL mode is {z.ssl_mode ?? "unknown"}. Add “Zone → Config Rules → Edit” to the token (Cloudflare dashboard → My
            Profile → API Tokens), then check the connection; or set the zone’s own mode:
          </p>
          <ZoneStrictButton zone={z} onDone={onChanged} />
        </Notice>
      ))}
      {inactive.map((z) => (
        <Notice key={`status-${z.connection_id}-${z.zone}`} tone="idle" title={`${z.zone} isn’t active at Cloudflare yet`}>
          Cloudflare activates a zone once its nameservers point at Cloudflare; until then nothing that goes through Cloudflare is published there (status: {z.zone_status}).
        </Notice>
      ))}
      <ZonesTable zones={zones} />
    </>
  )
}

function ZonesTable({ zones }: { zones: readonly CloudflareZoneState[] }) {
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
            <WrappingStatus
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
              <WrappingStatus tone="success" label={ORIGIN_PULL_LABEL.own} detail={z.authenticated_origin_pulls_detail ?? undefined} />
            ) : (
              <WrappingStatus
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
  if (names.length === 0) return <p className={styles.note}>Nothing to show yet. Add a domain in a connected zone and its DNS status appears here.</p>
  return (
    <DataTable<CloudflareDnsName>
      label="Names Kubeify manages at Cloudflare"
      rows={names}
      rowKey={(n) => n.hostname}
      columns={[
        { key: "name", header: "Name", cell: (n) => <StackedCell primary={<span className="mono">{n.hostname}</span>} secondary={NAME_KIND_LABEL[n.kind] ?? n.kind} /> },
        { key: "state", header: "Status", cell: (n) => <ManagedNameStatus name={n} /> },
        { key: "records", header: "Records", hideOnNarrow: true, muted: true, cell: (n) => <RecordLines records={n.conflicts.length ? n.conflicts : n.records} /> },
        {
          key: "action",
          header: "",
          align: "end",
          cell: (n) =>
            n.state === "conflict" ? (
              <TakeOverButton name={n} onDone={onChanged} />
            ) : n.adopted_dns_only ? (
              <ProxyAdoptedButton name={n} onDone={onChanged} />
            ) : unapprovedOverlap(n).length > 0 ? (
              <WildcardRuleButton name={n} onDone={onChanged} />
            ) : n.trust_conflict ? (
              <OriginPullTakeOverButton name={n} onDone={onChanged} />
            ) : null,
        },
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
      {field("panel", "Dashboard address", "Automatic: through Cloudflare when Cloudflare’s free certificate covers the name.")}
      {field("base", "Generated addresses", "The record that covers every generated address (when any server answers for any app).")}
      {field(
        "ingress",
        "Shared address",
        "Automatic: direct, so domains outside Cloudflare can point at it. It lists your servers’ addresses, and Kubeify’s own names never point through it. Through Cloudflare hides them, but domains outside your Cloudflare account that CNAME to it stop working.",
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
                description="Kubeify rewrites these records to point at your servers (once; records added later stay untouched). A record that goes through Cloudflare keeps doing so."
                confirmLabel="Take over all"
                onConfirm={async () => {
                  // Each name with the records shown for it: if any changed meanwhile, nothing is taken over (409).
                  await api.post(`/cloudflare-connections/${first.connection_id}/take-over`, {
                    zone: first.zone,
                    names: group.map((n) => ({ hostname: n.hostname, record_ids: n.conflicts.map((r) => r.id).filter(Boolean) })),
                  })
                  notify.success(`Taking over ${group.length} names`, { description: "Check the DNS status for progress or missing permissions." })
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
          <p className={styles.note}>For every name in a connected zone, Kubeify keeps a DNS record pointing at your servers.</p>
          <Disclosure title="How Kubeify manages them">
            <p className={styles.note}>
              Names Cloudflare can proxy get the orange cloud, a Cloudflare origin certificate and SSL Full (strict) for that name only; the zone’s own settings stay as they
              are. Such a name is published only once it is ready, already going through Cloudflare, so your servers’ addresses never appear in DNS. Existing records that
              already point at your servers are adopted as they are. Other records Kubeify didn’t create are never changed unless you take them over.
            </p>
          </Disclosure>
          {data.data.names.some((n) => n.state === "missing_permission") ? (
            <Notice tone="warning" title="A permission is missing">
              Some names can’t be fully managed; each says which token permission to add. Replace the token with one that has it, then check the connection.
            </Notice>
          ) : null}
          {data.data.names.some((n) => n.adopted_dns_only) ? (
            <Notice tone="idle" title="Direct (DNS only), adopted">
              Kubeify adopted records that already pointed at your servers and keeps them direct, as they were. Send a name through Cloudflare to hide your servers’
              addresses.
            </Notice>
          ) : null}
          {"panel" in data.data ? <InstanceProxy data={data.data} /> : null}
          <BulkTakeOver names={data.data.names} onDone={reload} />
          <Names names={data.data.names} onChanged={reload} />
          <Zones zones={data.data.zones} onChanged={reload} />
          <FallbackReviews reviews={data.data.fallback_reviews} onDone={reload} />
        </div>
      )}
    </Section>
  )
}
