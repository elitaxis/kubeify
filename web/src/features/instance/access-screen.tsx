import { useSelector } from "@tanstack/react-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { saveForm, useAppForm } from "@/components/ui/app-form"
import { SwitchField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { AuthSettingsView, InstanceSettings, RegistrationMode } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import styles from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]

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

function domainList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((item) => item.trim().replace(/^@/, ""))
    .filter(Boolean)
}

function Registration({ settings }: { settings: InstanceSettings }) {
  const form = useAppForm({
    defaultValues: { registration_mode: settings.registration_mode, registration_domains: settings.registration_domains.join(", ") },
    onSubmit: async ({ value }) => {
      const next = await api.patch<InstanceSettings>("/instance/settings", { registration_mode: value.registration_mode, registration_domains: domainList(value.registration_domains) })
      setCached("/instance/settings", next)
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = values.registration_mode !== settings.registration_mode || domainList(values.registration_domains).join(",") !== settings.registration_domains.join(",")

  return (
    <Section id="registration" title="Sign-up" description="Invites always work, whatever you choose." layout="aside">
      <form className={styles.form} onSubmit={saveForm(form)}>
        <form.AppField name="registration_mode">{(field) => <field.Radio label="Who can create an account" options={modes} name="registration-mode" />}</form.AppField>
        {values.registration_mode === "email_domain" ? (
          <form.AppField name="registration_domains">
            {(field) => (
              <field.Text label="Email domains that can sign up" description="Separate with commas, like example.com, example.org." name="registration-domains" spellCheck={false} autoCapitalize="off" />
            )}
          </form.AppField>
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
  const form = useAppForm({
    defaultValues: {
      soft_delete_retention_days: settings.soft_delete_retention_days as number | null,
      audit_retention_days: settings.audit_retention_days as number | null,
    },
    onSubmit: async ({ value }) => {
      const next = await api.patch<InstanceSettings>("/instance/settings", value)
      setCached("/instance/settings", next)
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = values.soft_delete_retention_days !== settings.soft_delete_retention_days || values.audit_retention_days !== settings.audit_retention_days
  return (
    <Section id="retention" title="How long to keep" layout="aside">
      {/* What is refused is said on the save row, not at a field. */}
      <form className={styles.form} onSubmit={saveForm(form, { errorsFor: () => ({}) })}>
        <form.AppField name="soft_delete_retention_days">
          {(field) => <field.Number label="Time to restore" description="You can restore deleted projects and environments for this many days." min={1} max={365} unit="days" name="soft-delete-days" />}
        </form.AppField>
        <form.AppField name="audit_retention_days">
          {(field) => <field.Number label="Audit log entries" description="Enter 0 to keep them forever." min={0} max={3650} unit="days" name="audit-days" />}
        </form.AppField>
        <SaveBar dirty={dirty} pending={saving} />
      </form>
    </Section>
  )
}
