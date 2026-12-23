"use client"

import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import type { Route } from "next"
import { useState } from "react"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { ConfirmDialog } from "@/components/ui/dialog"
import { FormField, LabelsInput, NumberField, Segmented, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { startSave } from "@/components/ui/save-result"
import { RequireInstancePermission } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { MeshSettings, UpdateMeshSettings } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import { formatRelative, formatTimestamp } from "@/lib/format"
import styles from "@/features/shared/screens.module.css"
import instanceStyles from "./instance.module.css"
import { WriteOnly } from "./write-only"

const trail = [{ label: "Settings", href: "/settings" as Route }]

const HOUR = 3600
const DAY = 86_400
// PATCH /mesh accepts 0 (never) or 1 hour to 366 days.
const limits = { hours: { min: 1, max: 366 * 24 }, days: { min: 1, max: 366 } } as const
type Unit = keyof typeof limits

const providerNames: Record<string, string> = { wireguard: "WireGuard (built in)", tailscale: "Tailscale", none: "None" }

export function NetworkScreen() {
  return (
    <>
      <PageHeader title="Private network" trail={trail} />
      <SettingsBody>
        <RequireInstancePermission
          permission="instance:servers"
          title="You can’t change the private network."
          reason="Kubeify admins manage it."
        >
          <NetworkSettings />
        </RequireInstancePermission>
      </SettingsBody>
    </>
  )
}

function NetworkSettings() {
  const mesh = useApi<MeshSettings>("/mesh")
  if (mesh.error && !mesh.data) return <LoadError error={mesh.error} onRetry={() => mesh.reload()} what="the private network settings" />
  if (!mesh.data) return <SkeletonLines lines={6} label="Loading private network settings…" />
  return <KeepDraft version={mesh.data.updated_at + mesh.data.revision}><NetworkForm data={mesh.data} /></KeepDraft>
}

function splitInterval(secs: number): { amount: number; unit: Unit } {
  if (secs > 0 && secs % DAY === 0) return { amount: secs / DAY, unit: "days" }
  if (secs > 0) return { amount: Math.max(1, Math.round(secs / HOUR)), unit: "hours" }
  return { amount: 30, unit: "days" }
}

function sameTags(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((tag, index) => tag === b[index])
}

function NetworkForm({ data }: { data: MeshSettings }) {
  const wireguard = data.provider === "wireguard"
  const tailscale = data.provider === "tailscale"
  const initial = splitInterval(data.rotation_interval_secs)
  const [rotate, setRotate] = useState(data.rotation_interval_secs > 0)
  const [amount, setAmount] = useState<number | null>(initial.amount)
  const [unit, setUnit] = useState<Unit>(initial.unit)
  const [cidr, setCidr] = useState(data.overlay_cidr ?? "")
  const [loginServer, setLoginServer] = useState(data.tailscale?.login_server ?? "")
  const [tags, setTags] = useState<string[]>(data.tailscale?.tags ?? [])
  const [authKey, setAuthKey] = useState("")
  const [replacingKey, setReplacingKey] = useState(false)
  const [removingKey, setRemovingKey] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState(false)

  if (data.provider === "none") {
    return (
      <Section id="provider" title="Provider" description="Chosen when Kubeify was installed." layout="aside">
        <p className={styles.muted}>There is no private network. Servers connect to the main Kubeify server over encrypted connections and don’t reach each other directly.</p>
      </Section>
    )
  }

  const changes = (): UpdateMeshSettings | { error: string } => {
    const next: UpdateMeshSettings = {}
    if (wireguard) {
      let secs = 0
      if (rotate) {
        const range = limits[unit]
        if (amount === null || !Number.isInteger(amount) || amount < range.min || amount > range.max) return { error: `Enter a whole number of ${unit} from ${range.min} to ${range.max}.` }
        secs = amount * (unit === "days" ? DAY : HOUR)
      }
      if (secs !== data.rotation_interval_secs) next.rotation_interval_secs = secs
      if (!data.cidr_locked && cidr.trim() !== (data.overlay_cidr ?? "")) next.overlay_cidr = cidr.trim()
    }
    if (tailscale) {
      if (loginServer.trim() !== (data.tailscale?.login_server ?? "")) next.tailscale_login_server = loginServer.trim()
      if (!sameTags(tags, data.tailscale?.tags ?? [])) next.tailscale_tags = tags
      if (authKey) next.tailscale_auth_key = authKey
    }
    return next
  }

  const pending = changes()
  const dirty = "error" in pending || Object.keys(pending).length > 0

  const providerItems: DetailItem[] = [
    { term: "Provider", value: providerNames[data.provider] ?? data.provider },
    ...(wireguard ? [{ term: "UDP port", value: <span className="mono">{data.listen_port}</span> }] : []),
    {
      term: "Last change",
      value: (
        <time dateTime={data.updated_at} title={formatTimestamp(data.updated_at)}>
          {formatRelative(data.updated_at)}
        </time>
      ),
    },
  ]

  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault()
        setErrors({})
        const body = changes()
        if ("error" in body) {
          setErrors({ rotation_interval_secs: body.error })
          return
        }
        const attempt = startSave(event)
        setSaving(true)
        try {
          const next = await api.patch<MeshSettings>("/mesh", body)
          setCached("/mesh", next)
          attempt.saved("Servers pick up the change within seconds.")
        } catch (caught) {
          const byField = fieldErrors(caught)
          setErrors(byField)
          attempt.failed(errorMessage(caught), byField)
        } finally {
          setSaving(false)
        }
      }}
    >
      {data.control_endpoint_public ? (
        <Notice tone="warning" title="Servers still connect over the public join port">
          Servers reach the main Kubeify server through the join port until it is on the private network. Run kubeify install on it again once the private network works there.
        </Notice>
      ) : null}
      {data.control_route_healthy ? null : (
        <Notice tone="danger" title="Servers may not reach the main Kubeify server">
          {data.control_route_problem ?? "The main Kubeify server hasn’t recently reported a working private network."} Run kubeify status on it.
        </Notice>
      )}
      <Section id="provider" title="Provider" description="Chosen when Kubeify was installed; it can’t change." layout="aside">
        <DetailList items={providerItems} termWidth="7rem" label="Private network" />
      </Section>

      {wireguard ? (
        <Section id="addresses" title="Server addresses" description="Each server gets one address from this range." layout="aside">
          {data.cidr_locked ? (
            <div className={styles.form}>
              <DetailList items={[{ term: "Address range", value: <span className="mono">{data.overlay_cidr ?? "—"}</span> }]} termWidth="7rem" label="Server addresses" />
              <p className={styles.muted}>Locked, because servers already have addresses in this range.</p>
            </div>
          ) : (
            <div className={styles.form}>
              <FormField label="Address range" description="A private IPv4 range from /16 to /26. It locks once the first server joins." error={errors.overlay_cidr}>
                <TextInput name="overlay-cidr" mono spellCheck={false} autoCapitalize="off" required value={cidr} onValueChange={(value: string) => setCidr(value)} />
              </FormField>
            </div>
          )}
        </Section>
      ) : null}

      {wireguard ? (
        <Section id="rotation" title="Key rotation" description="Servers get new WireGuard keys one at a time, without dropping connections." layout="aside">
          <div className={styles.form}>
            <SwitchField label="Rotate keys automatically" checked={rotate} onCheckedChange={(checked: boolean) => setRotate(checked)} />
            {rotate ? (
              <div className={instanceStyles.interval}>
                <FormField label="Every" error={errors.rotation_interval_secs}>
                  <NumberField name="rotation-interval" value={amount} onValueChange={(value: number | null) => setAmount(value)} min={limits[unit].min} max={limits[unit].max} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
                </FormField>
                <Segmented
                  aria-label="Interval unit"
                  value={unit}
                  onValueChange={(value) => setUnit(value === "hours" ? "hours" : "days")}
                  options={[
                    { value: "days", label: "Days" },
                    { value: "hours", label: "Hours" },
                  ]}
                />
              </div>
            ) : (
              <p className={styles.muted}>Keys stay until you rotate a server’s key from its page.</p>
            )}
          </div>
        </Section>
      ) : null}

      {tailscale ? (
        <Section id="tailscale" title="Tailscale" description="New servers join your Tailscale network with these settings." layout="aside">
          <div className={styles.form}>
            <FormField label="Login server" description="Your Headscale URL. Leave empty for Tailscale’s own." error={errors.tailscale_login_server}>
              <TextInput name="tailscale-login-server" type="url" mono spellCheck={false} autoCapitalize="off" placeholder="https://headscale.example.com" value={loginServer} onValueChange={(value: string) => setLoginServer(value)} />
            </FormField>
            <FormField label="Tags" description="Access-control tags the servers use, like tag:kubeify. Press space or Enter to add one." error={errors.tailscale_tags}>
              <LabelsInput defaultValue={data.tailscale?.tags ?? []} onValueChange={setTags} placeholder="tag:kubeify" />
            </FormField>
            <WriteOnly
              label="Auth key"
              isSet={Boolean(data.tailscale?.auth_key_set)}
              editing={replacingKey}
              onEdit={() => setReplacingKey(true)}
              onRemove={() => setRemovingKey(true)}
            >
              <FormField
                label="Auth key"
                description={data.tailscale?.auth_key_set ? "Replaces the stored key when you save." : "Stored encrypted. It’s never shown again."}
                error={errors.tailscale_auth_key ?? errors.tailscale}
              >
                <TextInput type="password" name="tailscale-auth-key" autoComplete="new-password" value={authKey} onValueChange={(value: string) => setAuthKey(value)} />
              </FormField>
            </WriteOnly>
            <ConfirmDialog
              open={removingKey}
              onOpenChange={setRemovingKey}
              tone="danger"
              title="Remove the stored auth key?"
              description="Servers already on your Tailscale network stay there. New servers can’t join it until you set a key again."
              confirmLabel="Remove key"
              onConfirm={async () => {
                const next = await api.patch<MeshSettings>("/mesh", { tailscale_auth_key: "" })
                setCached("/mesh", next)
                announce("Removed the Tailscale auth key")
              }}
            />
          </div>
        </Section>
      ) : null}

      <SaveBar dirty={dirty} pending={saving} primary />
    </form>
  )
}
