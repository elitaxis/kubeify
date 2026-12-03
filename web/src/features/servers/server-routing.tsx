"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DetailList } from "@/components/ui/detail-list"
import { FormField, TextInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { Server, ServerRouting } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import shared from "@/features/shared/screens.module.css"

// The edge router's routing state and the address used for DNS hints and sslip.io-style names.
export function ServerRoutingSection({ server, canManage }: { server: Server; canManage: boolean }) {
  const key = canManage ? `/servers/${server.id}/routing` : null
  const routing = useApi<ServerRouting>(key)
  if (!canManage) return null
  return (
    <Section id="server-routing" title="Domains and edge router" layout="aside" description="Traefik on this server routes domains on ports 80 and 443 and owns published ports.">
      {routing.error ? (
        <LoadError error={routing.error} onRetry={() => routing.reload()} what="routing" />
      ) : routing.data ? (
        <RoutingForm key={routing.data.public_address_override ? (routing.data.public_address ?? "") : ""} serverId={server.id} data={routing.data} />
      ) : null}
    </Section>
  )
}

function RoutingForm({ serverId, data }: { serverId: string; data: ServerRouting }) {
  const [address, setAddress] = useState(data.public_address_override ? (data.public_address ?? "") : "")
  const [error, setError] = useState<string | undefined>()
  const current = data.public_address_override ? (data.public_address ?? "") : ""
  return (
    <div>
      <DetailList
        items={[
          {
            term: "Routing",
            value: data.last_error ? (
              <Status tone="danger" label="Not applied" detail={data.last_error} />
            ) : data.revision === 0 ? (
              <Status tone="idle" label="Nothing routed here yet" />
            ) : data.in_sync ? (
              <Status tone="success" label={`Up to date (revision ${data.applied_revision})`} />
            ) : (
              <Status tone="progress" label="Applying" live />
            ),
          },
          { term: "Published", value: data.published.length ? <span className="mono">{data.published.join(", ")}</span> : "None" },
          ...(data.front_door ? [{ term: "HTTPS", value: "Through the control plane’s Traefik on 443" }] : []),
        ]}
      />
      <form
        className={shared.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setError(undefined)
          try {
            const next = await api.put<ServerRouting>(`/servers/${serverId}/routing`, { public_address: address.trim() || null })
            setCached(`/servers/${serverId}/routing`, next)
            notify.success(address.trim() ? `Public address set to ${address.trim()}` : "Public address detected automatically")
          } catch (caught) {
            const byField = fieldErrors(caught)
            setError(byField.public_address)
            if (!byField.public_address) notify.error("Couldn’t save", { description: errorMessage(caught) })
          }
        }}
      >
        <FormField
          label="Public address"
          error={error}
          description={data.public_address && !data.public_address_override ? `Detected: ${data.public_address}. Set it when the server sits behind NAT.` : "Used for DNS hints and sslip.io-style names."}
        >
          <TextInput mono value={address} onValueChange={(next: string) => setAddress(next)} spellCheck={false} placeholder={data.public_address ?? "203.0.113.7"} name="public-address" />
        </FormField>
        <div className={shared.formActions}>
          <Button type="submit" disabled={address.trim() === current}>
            Save address
          </Button>
        </div>
      </form>
    </div>
  )
}
