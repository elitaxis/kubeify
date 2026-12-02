"use client"

import type { Route } from "next"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { FormField, NumberField, RadioField, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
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
  { value: "disabled", label: "Closed", description: "Only admins add people, by invite." },
  { value: "invite_only", label: "Invite only", description: "Anyone with a valid invite can sign up." },
  { value: "email_domain", label: "Email domains", description: "Anyone with an address at the domains below can sign up." },
  { value: "open", label: "Open", description: "Anyone who can reach this instance can sign up." },
]

export function AccessScreen() {
  return (
    <>
      <PageHeader title="Sign-in and registration" trail={trail} />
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

  if (settings.error) return <LoadError error={settings.error} onRetry={() => settings.reload()} what="instance settings" />
  if (auth.error) return <LoadError error={auth.error} onRetry={() => auth.reload()} what="sign-in settings" />
  if (!settings.data || !auth.data) return <SkeletonLines lines={6} label="Loading settings…" />

  return (
    <div>
      <Registration key={settings.data.updated_at} settings={settings.data} />
      <SignInMethods auth={auth.data} />
      <Retention key={settings.data.updated_at} settings={settings.data} />
    </div>
  )
}

function Registration({ settings }: { settings: InstanceSettings }) {
  const [mode, setMode] = useState<RegistrationMode>(settings.registration_mode)
  const [domains, setDomains] = useState(settings.registration_domains.join(", "))
  const [errors, setErrors] = useState<Record<string, string>>({})

  const domainList = domains
    .split(/[\s,]+/)
    .map((item) => item.trim().replace(/^@/, ""))
    .filter(Boolean)
  const dirty = mode !== settings.registration_mode || domainList.join(",") !== settings.registration_domains.join(",")

  return (
    <Section id="registration" title="Registration" description="Who can create an account. Invites always work, whatever you choose." layout="aside">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setErrors({})
          try {
            const next = await api.patch<InstanceSettings>("/instance/settings", { registration_mode: mode, registration_domains: domainList })
            setCached("/instance/settings", next)
            notify.success("Registration saved")
          } catch (caught) {
            const byField = fieldErrors(caught)
            setErrors(byField)
            if (Object.keys(byField).length === 0) notify.error("Couldn’t save registration", { description: errorMessage(caught) })
          }
        }}
      >
        <RadioField label="Sign-up" options={modes} value={mode} onValueChange={(value) => setMode(value as RegistrationMode)} name="registration-mode" />
        {mode === "email_domain" ? (
          <FormField label="Allowed domains" description="Comma-separated, like example.com, example.org." error={errors.registration_domains}>
            <TextInput name="registration-domains" spellCheck={false} autoCapitalize="off" value={domains} onValueChange={(value: string) => setDomains(value)} />
          </FormField>
        ) : null}
        <div className={styles.formActions}>
          <Button type="submit" disabled={!dirty}>
            Save
          </Button>
        </div>
      </form>
    </Section>
  )
}

function SignInMethods({ auth }: { auth: AuthSettingsView }) {
  const update = async (patch: Partial<Pick<AuthSettingsView, "password_enabled" | "passkeys_enabled" | "require_two_factor">>, done: string) => {
    try {
      const next = await api.patch<AuthSettingsView>("/instance/auth", patch)
      setCached("/instance/auth", next)
      notify.success(done)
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
          onCheckedChange={(checked: boolean) => update({ require_two_factor: checked }, checked ? "Two-factor is now required" : "Two-factor is optional")}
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
  const [softDelete, setSoftDelete] = useState<number | null>(settings.soft_delete_retention_days)
  const [audit, setAudit] = useState<number | null>(settings.audit_retention_days)
  const dirty = softDelete !== settings.soft_delete_retention_days || audit !== settings.audit_retention_days
  return (
    <Section id="retention" title="Retention" description="How long deleted things and audit entries are kept." layout="aside">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          try {
            const next = await api.patch<InstanceSettings>("/instance/settings", { soft_delete_retention_days: softDelete, audit_retention_days: audit })
            setCached("/instance/settings", next)
            notify.success("Retention saved")
          } catch (caught) {
            notify.error("Couldn’t save retention", { description: errorMessage(caught) })
          }
        }}
      >
        <FormField label="Recovery window for deleted projects and environments" description="In days.">
          <NumberField value={softDelete} onValueChange={(value: number | null) => setSoftDelete(value)} min={1} max={365} name="soft-delete-days" />
        </FormField>
        <FormField label="Keep audit entries for" description="In days. 0 keeps them forever.">
          <NumberField value={audit} onValueChange={(value: number | null) => setAudit(value)} min={0} max={3650} name="audit-days" />
        </FormField>
        <div className={styles.formActions}>
          <Button type="submit" disabled={!dirty}>
            Save
          </Button>
        </div>
      </form>
    </Section>
  )
}
