import { useSelector } from "@tanstack/react-form"
import { useState } from "react"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { saveForm, showFieldErrors, useAppForm } from "@/components/ui/app-form"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { ConfirmDialog } from "@/components/ui/dialog"
import { LabelsInput, Segmented } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { RequireInstancePermission } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { MeshSettings, UpdateMeshSettings } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import { formatRelative, formatTimestamp } from "@/lib/format"
import styles from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"
import instanceStyles from "./instance.module.css"
import { WriteOnly } from "./write-only"

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]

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

function valuesFrom(data: MeshSettings) {
  const interval = splitInterval(data.rotation_interval_secs)
  return {
    rotate: data.rotation_interval_secs > 0,
    amount: interval.amount as number | null,
    unit: interval.unit,
    overlay_cidr: data.overlay_cidr ?? "",
    tailscale_login_server: data.tailscale?.login_server ?? "",
    tailscale_tags: data.tailscale?.tags ?? [],
    tailscale_auth_key: "",
  }
}
type NetworkValues = ReturnType<typeof valuesFrom>

// Why the typed interval can't be sent.
function intervalProblem(data: MeshSettings, { rotate, amount, unit }: NetworkValues): string | undefined {
  if (data.provider !== "wireguard" || !rotate) return undefined
  const range = limits[unit]
  if (amount !== null && Number.isInteger(amount) && amount >= range.min && amount <= range.max) return undefined
  return `Enter a whole number of ${unit} from ${range.min} to ${range.max}.`
}

function changesOf(data: MeshSettings, values: NetworkValues): UpdateMeshSettings {
  const next: UpdateMeshSettings = {}
  if (data.provider === "wireguard") {
    const secs = values.rotate ? (values.amount ?? 0) * (values.unit === "days" ? DAY : HOUR) : 0
    if (secs !== data.rotation_interval_secs) next.rotation_interval_secs = secs
    if (!data.cidr_locked && values.overlay_cidr.trim() !== (data.overlay_cidr ?? "")) next.overlay_cidr = values.overlay_cidr.trim()
  }
  if (data.provider === "tailscale") {
    if (values.tailscale_login_server.trim() !== (data.tailscale?.login_server ?? "")) next.tailscale_login_server = values.tailscale_login_server.trim()
    if (!sameTags(values.tailscale_tags, data.tailscale?.tags ?? [])) next.tailscale_tags = values.tailscale_tags
    if (values.tailscale_auth_key) next.tailscale_auth_key = values.tailscale_auth_key
  }
  return next
}

// The interval is typed as an amount and a unit, and what's wrong with Tailscale as a whole is said at its key.
function errorsFor(error: unknown) {
  const byField = fieldErrors(error)
  return { ...byField, amount: byField.rotation_interval_secs, tailscale_auth_key: byField.tailscale_auth_key ?? byField.tailscale }
}

function NetworkForm({ data }: { data: MeshSettings }) {
  const wireguard = data.provider === "wireguard"
  const tailscale = data.provider === "tailscale"
  const [replacingKey, setReplacingKey] = useState(false)
  const [removingKey, setRemovingKey] = useState(false)
  const form = useAppForm({
    defaultValues: valuesFrom(data),
    onSubmit: async ({ value }) => {
      const next = await api.patch<MeshSettings>("/mesh", changesOf(data, value))
      setCached("/mesh", next)
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)

  if (data.provider === "none") {
    return (
      <Section id="provider" title="Provider" description="Chosen when Kubeify was installed." layout="aside">
        <p className={styles.muted}>There is no private network. Servers connect to the main Kubeify server over encrypted connections and don’t reach each other directly.</p>
      </Section>
    )
  }

  const problem = intervalProblem(data, values)
  const dirty = Boolean(problem) || Object.keys(changesOf(data, values)).length > 0
  const save = saveForm(form, { errorsFor, note: "Servers pick up the change within seconds." })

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
      onSubmit={(event) => {
        if (!problem) return save(event)
        event.preventDefault()
        showFieldErrors(form, { amount: problem })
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
              <form.AppField name="overlay_cidr">
                {(field) => (
                  <field.Text label="Address range" description="A private IPv4 range from /16 to /26. It locks once the first server joins." name="overlay-cidr" mono spellCheck={false} autoCapitalize="off" required />
                )}
              </form.AppField>
            </div>
          )}
        </Section>
      ) : null}

      {wireguard ? (
        <Section id="rotation" title="Key rotation" description="Servers get new WireGuard keys one at a time, without dropping connections." layout="aside">
          <div className={styles.form}>
            <form.AppField name="rotate">{(field) => <field.Switch label="Rotate keys automatically" />}</form.AppField>
            {values.rotate ? (
              <div className={instanceStyles.interval}>
                <form.AppField name="amount">
                  {(field) => (
                    <field.Number label="Every" name="rotation-interval" min={limits[values.unit].min} max={limits[values.unit].max} format={{ useGrouping: false, maximumFractionDigits: 0 }} />
                  )}
                </form.AppField>
                <form.AppField name="unit">
                  {(field) => (
                    <Segmented
                      aria-label="Interval unit"
                      value={field.state.value}
                      onValueChange={(value) => field.handleChange(value === "hours" ? "hours" : "days")}
                      options={[
                        { value: "days", label: "Days" },
                        { value: "hours", label: "Hours" },
                      ]}
                    />
                  )}
                </form.AppField>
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
            <form.AppField name="tailscale_login_server">
              {(field) => (
                <field.Text
                  label="Login server"
                  description="Your Headscale URL. Leave empty for Tailscale’s own."
                  name="tailscale-login-server"
                  type="url"
                  mono
                  spellCheck={false}
                  autoCapitalize="off"
                  placeholder="https://headscale.example.com"
                />
              )}
            </form.AppField>
            <form.AppField name="tailscale_tags">
              {(field) => (
                <field.Box label="Tags" description="Access-control tags the servers use, like tag:kubeify. Press space or Enter to add one.">
                  <LabelsInput defaultValue={data.tailscale?.tags ?? []} onValueChange={(tags) => field.handleChange(tags)} placeholder="tag:kubeify" />
                </field.Box>
              )}
            </form.AppField>
            <WriteOnly
              label="Auth key"
              isSet={Boolean(data.tailscale?.auth_key_set)}
              editing={replacingKey}
              onEdit={() => setReplacingKey(true)}
              onRemove={() => setRemovingKey(true)}
            >
              <form.AppField name="tailscale_auth_key">
                {(field) => (
                  <field.Text
                    label="Auth key"
                    description={data.tailscale?.auth_key_set ? "Replaces the stored key when you save." : "Stored encrypted. It’s never shown again."}
                    type="password"
                    name="tailscale-auth-key"
                    autoComplete="new-password"
                  />
                )}
              </form.AppField>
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
