"use client"

import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import type { Route } from "next"
import { useState } from "react"
import { FormField, NumberField, RadioField, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { startSave } from "@/components/ui/save-result"
import { notify } from "@/components/ui/toast"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { AuthSettingsView, InstanceSettings, RegistrationMode } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import styles from "@/features/shared/screens.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]

const modes: { value: RegistrationMode; label: string; description: string }[] = [
  { value: "disabled", label: "Invite only", description: "New accounts come only from an invite." },
  { value: "email_domain", label: "Email domains", description: "Anyone with an email address at the domains below can sign up." },
  { value: "open", label: "Open", description: "Anyone who can reach this Kubeify can sign up." },
]

export function AccessScreen() {
  return (
    <>
      <PageHeader title="Sign-in and sign-up" trail={trail} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <AccessSettings />
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}

function AccessSettings() {
  const settings = useApi<InstanceSettings>("/instance/settings")
  const auth = useApi<AuthSettingsView>("/instance/auth")

  if (settings.error) return <LoadError error={settings.error} onRetry={() => settings.reload()} what="these settings" />
  if (auth.error) return <LoadError error={auth.error} onRetry={() => auth.reload()} what="sign-in settings" />
  if (!settings.data || !auth.data) return <SkeletonLines lines={6} label="Loading settings…" />

  return (
    <div>
      <KeepDraft version={settings.data.updated_at}><Registration settings={settings.data} /></KeepDraft>
      <SignInMethods auth={auth.data} />
      <KeepDraft version={settings.data.updated_at}><Retention settings={settings.data} /></KeepDraft>
    </div>
  )
}

function Registration({ settings }: { settings: InstanceSettings }) {
  const [saving, setSaving] = useState(false)
  const [mode, setMode] = useState<RegistrationMode>(settings.registration_mode)
  const [domains, setDomains] = useState(settings.registration_domains.join(", "))
  const [errors, setErrors] = useState<Record<string, string>>({})

  const domainList = domains
    .split(/[\s,]+/)
    .map((item) => item.trim().replace(/^@/, ""))
    .filter(Boolean)
  const dirty = mode !== settings.registration_mode || domainList.join(",") !== settings.registration_domains.join(",")

  return (
    <Section id="registration" title="Sign-up" description="Invites always work, whatever you choose." layout="aside">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setErrors({})
          const attempt = startSave(event)
          setSaving(true)
          try {
            const next = await api.patch<InstanceSettings>("/instance/settings", { registration_mode: mode, registration_domains: domainList })
            setCached("/instance/settings", next)
            attempt.saved()
          } catch (caught) {
            const byField = fieldErrors(caught)
            setErrors(byField)
            attempt.failed(errorMessage(caught), byField)
          } finally {
            setSaving(false)
          }
        }}
      >
        <RadioField label="Who can create an account" options={modes} value={mode} onValueChange={(value) => setMode(value as RegistrationMode)} name="registration-mode" />
        {mode === "email_domain" ? (
          <FormField label="Email domains that can sign up" description="Separate with commas, like example.com, example.org." error={errors.registration_domains}>
            <TextInput name="registration-domains" spellCheck={false} autoCapitalize="off" value={domains} onValueChange={(value: string) => setDomains(value)} />
          </FormField>
        ) : null}
        <SaveBar dirty={dirty} pending={saving} />
      </form>
    </Section>
  )
}

function SignInMethods({ auth }: { auth: AuthSettingsView }) {
  const update = async (patch: Partial<Pick<AuthSettingsView, "password_enabled" | "passkeys_enabled" | "require_two_factor">>, done: string) => {
    try {
      const next = await api.patch<AuthSettingsView>("/instance/auth", patch)
      setCached("/instance/auth", next)
      announce(done)
    } catch (caught) {
      notify.error("Couldn’t change sign-in", { description: errorMessage(caught) })
    }
  }
  return (
    <Section id="sign-in" title="Sign-in" description="Changes apply on the next sign-in." layout="aside">
      <div className={styles.form}>
        <SwitchField
          label="Require two-factor authentication"
          description="Everyone must add an authenticator app or a passkey before they can use Kubeify."
          checked={auth.require_two_factor}
          onCheckedChange={(checked: boolean) => update({ require_two_factor: checked }, checked ? "Two-factor sign-in is now required" : "Two-factor sign-in is optional")}
        />
        <SwitchField
          label="Email and password"
          checked={auth.password_enabled}
          onCheckedChange={(checked: boolean) => update({ password_enabled: checked }, checked ? "Password sign-in is on" : "Password sign-in is off")}
        />
        <SwitchField
          label="Passkeys"
          description={auth.webauthn_rp_id ? <>For <span className="mono">{auth.webauthn_rp_id}</span>.</> : undefined}
          checked={auth.passkeys_enabled}
          onCheckedChange={(checked: boolean) => update({ passkeys_enabled: checked }, checked ? "Passkeys are on" : "Passkeys are off")}
        />
        {!auth.passkeys_available ? (
          <Notice tone="warning" title="Passkeys can’t work here yet">
            {auth.passkeys_unavailable_reason ?? "They need a domain name, not an IP address."}
          </Notice>
        ) : null}
      </div>
    </Section>
  )
}

function Retention({ settings }: { settings: InstanceSettings }) {
  const [saving, setSaving] = useState(false)
  const [softDelete, setSoftDelete] = useState<number | null>(settings.soft_delete_retention_days)
  const [audit, setAudit] = useState<number | null>(settings.audit_retention_days)
  const dirty = softDelete !== settings.soft_delete_retention_days || audit !== settings.audit_retention_days
  return (
    <Section id="retention" title="How long to keep" layout="aside">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          const attempt = startSave(event)
          setSaving(true)
          try {
            const next = await api.patch<InstanceSettings>("/instance/settings", { soft_delete_retention_days: softDelete, audit_retention_days: audit })
            setCached("/instance/settings", next)
            attempt.saved()
          } catch (caught) {
            attempt.failed(errorMessage(caught))
          } finally {
            setSaving(false)
          }
        }}
      >
        <FormField label="Time to restore" description="You can restore deleted projects and environments for this many days.">
          <NumberField value={softDelete} onValueChange={(value: number | null) => setSoftDelete(value)} min={1} max={365} unit="days" name="soft-delete-days" />
        </FormField>
        <FormField label="Audit log entries" description="Enter 0 to keep them forever.">
          <NumberField value={audit} onValueChange={(value: number | null) => setAudit(value)} min={0} max={3650} unit="days" name="audit-days" />
        </FormField>
        <SaveBar dirty={dirty} pending={saving} />
      </form>
    </Section>
  )
}
