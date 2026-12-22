"use client"

import { SaveBar } from "@/components/ui/save-bar"
import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { DetailList } from "@/components/ui/detail-list"
import { FormField, Segmented, TextInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { WrappingStatus } from "@/features/cloudflare/wrapping-status"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { OriginFindings } from "@/features/shared/origin-findings"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { CloudflareOnly, Server, ServerOrigin, ServerRouting } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import shared from "@/features/shared/screens.module.css"

// The web router's state and the address used for DNS hints and instant (sslip.io) addresses.
export function ServerRoutingSection({ server, canManage }: { server: Server; canManage: boolean }) {
  const key = canManage ? `/servers/${server.id}/routing` : null
  const routing = useApi<ServerRouting>(key)
  if (!canManage) return null
  return (
    <Section id="server-routing" title="Web traffic" layout="aside" description="Kubeify’s web router on this server handles ports 80 and 443 and apps’ published ports.">
      {routing.error ? (
        <LoadError error={routing.error} onRetry={() => routing.reload()} what="routing" />
      ) : routing.data ? (
        <RoutingForm key={routing.data.public_address_override ? (routing.data.public_address ?? "") : ""} serverId={server.id} data={routing.data} />
      ) : null}
      <CloudflareOnlyBlock serverId={server.id} />
    </Section>
  )
}

function RoutingForm({ serverId, data }: { serverId: string; data: ServerRouting }) {
  const [address, setAddress] = useState(data.public_address_override ? (data.public_address ?? "") : "")
  const [error, setError] = useState<string | undefined>()
  const [saving, setSaving] = useState(false)
  const current = data.public_address_override ? (data.public_address ?? "") : ""
  return (
    <div>
      <DetailList
        items={[
          {
            term: "Web router",
            value: data.last_error ? (
              <Status tone="danger" label="Not applied" detail={data.last_error} />
            ) : data.revision === 0 ? (
              <Status tone="idle" label="Nothing routed here yet" />
            ) : data.in_sync ? (
              <Status tone="success" label="Up to date" />
            ) : (
              <Status tone="progress" label="Updating" live />
            ),
          },
          { term: "Published ports", value: data.published.length ? <span className="mono">{data.published.join(", ")}</span> : "None" },
          ...(data.front_door ? [{ term: "HTTPS", value: "Through the main Kubeify server (port 443)" }] : []),
        ]}
      />
      <form
        className={shared.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setError(undefined)
          setSaving(true)
          try {
            const next = await api.put<ServerRouting>(`/servers/${serverId}/routing`, { public_address: address.trim() || null })
            setCached(`/servers/${serverId}/routing`, next)
            notify.success(address.trim() ? `Public address set to ${address.trim()}` : "Public address detected automatically")
          } catch (caught) {
            const byField = fieldErrors(caught)
            setError(byField.public_address)
            if (!byField.public_address) notify.error("Couldn’t save", { description: errorMessage(caught) })
          } finally {
            setSaving(false)
          }
        }}
      >
        <FormField
          label="Public address"
          error={error}
          description={data.public_address && !data.public_address_override ? `Detected as ${data.public_address}. Set it yourself if the server is behind NAT.` : "Shown as the address to point DNS records at, and used for instant addresses (sslip.io)."}
        >
          <TextInput mono value={address} onValueChange={(next: string) => setAddress(next)} spellCheck={false} placeholder={data.public_address ?? "203.0.113.7"} name="public-address" />
        </FormField>
        <SaveBar dirty={address.trim() !== current} pending={saving} saveLabel="Save address" onDiscard={() => setAddress(current)} />
      </form>
    </div>
  )
}

// Origin protection (decision n77): whether only Cloudflare reaches this server's ports 80 and 443, why not, and
// what reveals its address anyway.
function CloudflareOnlyBlock({ serverId }: { serverId: string }) {
  const key = `/servers/${serverId}/origin`
  const origin = useApi<ServerOrigin>(key)
  const [saving, setSaving] = useState(false)
  if (origin.error) return <LoadError error={origin.error} onRetry={() => origin.reload()} what="origin protection" />
  if (!origin.data) return null
  const o = origin.data
  const change = async (mode: CloudflareOnly) => {
    setSaving(true)
    try {
      const next = await api.put<ServerOrigin>(key, { cloudflare_only: mode })
      setCached(key, next)
      notify.success(next.cloudflare_only_active ? "Only Cloudflare reaches ports 80 and 443" : "Ports 80 and 443 stay open to everyone", {
        description: next.cloudflare_only_active ? "The host firewall is updated within seconds." : next.blockers[0]?.message,
      })
    } catch (caught) {
      notify.error("Couldn’t change it", { description: errorMessage(caught) })
    } finally {
      setSaving(false)
    }
  }
  return (
    <div className={shared.subBlock}>
      <FormField
        label="Cloudflare-only firewall"
        description={
          <>
            Ports 80 and 443 accept only Cloudflare’s addresses, so visitors can’t go around Cloudflare. Automatic turns it on once this Kubeify is{" "}
            <Link className="link" href={"/settings/instance/domains#cloudflare" as Route}>
              behind Cloudflare
            </Link>{" "}
            and every name this server answers goes through Cloudflare.
          </>
        }
      >
        <Segmented
          aria-label="Cloudflare-only firewall"
          value={o.cloudflare_only}
          disabled={saving}
          onValueChange={(v: string | null) => {
            if (v === "auto" || v === "on" || v === "off") void change(v)
          }}
          options={[
            { value: "auto", label: "Automatic" },
            { value: "on", label: "On", disabled: Boolean(o.on_refused) && o.cloudflare_only !== "on" },
            { value: "off", label: "Off" },
          ]}
        />
      </FormField>
      <WrappingStatus
        tone={o.cloudflare_only_active ? (o.in_sync ? "success" : "progress") : "idle"}
        label={o.cloudflare_only_active ? "Only Cloudflare reaches ports 80 and 443" : "Ports 80 and 443 are open to everyone"}
        detail={o.cloudflare_only_active ? (o.in_sync ? undefined : "Applying.") : o.blockers[0]?.message}
        live={!o.in_sync}
      />
      {o.on_refused ? <p className={shared.muted}>{o.on_refused.message}</p> : null}
      {o.exposures.length ? <OriginFindings findings={o.exposures} label="What reveals this server’s address" /> : null}
    </div>
  )
}
