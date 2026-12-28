import { useSelector } from "@tanstack/react-form"
import { useState } from "react"
import { saveForm, sendForm, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { Button } from "@/components/ui/button"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { SaveBar } from "@/components/ui/save-bar"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { MailProviderKind, MailSettingsView, SmtpSecurity } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import { useSignedInUser } from "@/lib/session"
import styles from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"
import { WriteOnly } from "./write-only"

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]

export function MailScreen() {
  return (
    <>
      <PageHeader title="Email" trail={trail} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <MailSettings />
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}

function MailSettings() {
  const mail = useApi<MailSettingsView>("/instance/mail")
  if (mail.error) return <LoadError error={mail.error} onRetry={() => mail.reload()} what="email settings" />
  if (!mail.data) return <SkeletonLines lines={6} label="Loading email settings…" />
  return <KeepDraft version={JSON.stringify(mail.data)}><MailForm data={mail.data} reload={() => mail.reload()} /></KeepDraft>
}

function MailForm({ data, reload }: { data: MailSettingsView; reload: () => Promise<void> }) {
  const configured = data.configured
  const stored = configured ? data.smtp : null
  const saved = {
    provider: (configured ? (data.provider ?? "smtp") : "smtp") as MailProviderKind,
    from_address: data.from_address ?? "",
    from_name: data.from_name ?? "",
    host: stored?.host ?? "",
    port: (stored?.port ?? 587) as number | null,
    security: (stored?.security ?? "starttls") as SmtpSecurity,
    username: stored?.username ?? "",
    password: "",
    api_key: "",
  }
  const [replacing, setReplacing] = useState(false)
  const form = useAppForm({
    defaultValues: saved,
    onSubmit: async ({ value }) => {
      const next = await api.put<MailSettingsView>("/instance/mail", {
        provider: value.provider,
        from_address: value.from_address.trim(),
        from_name: value.from_name.trim() || null,
        smtp:
          value.provider === "smtp"
            ? { host: value.host.trim(), port: value.port, security: value.security, username: value.username.trim() || null, ...(value.password ? { password: value.password } : {}) }
            : null,
        resend: value.provider === "resend" ? (value.api_key ? { api_key: value.api_key } : {}) : null,
      })
      setCached("/instance/mail", next)
      form.setFieldValue("password", "")
      form.setFieldValue("api_key", "")
      setReplacing(false)
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const { provider } = values
  const relevant: (keyof typeof saved)[] = ["from_address", "from_name", ...(provider === "smtp" ? (["host", "port", "security", "username", "password"] as const) : (["api_key"] as const))]
  const dirty = !configured || provider !== data.provider || relevant.some((name) => values[name] !== saved[name])
  const secretSet = provider === "smtp" ? Boolean(data.smtp?.password_set) && data.provider === "smtp" : Boolean(data.resend_api_key_set) && data.provider === "resend"

  return (
    <div>
      <form onSubmit={saveForm(form)}>
        {!configured ? (
          <Notice tone="warning" title="Email isn’t set up">
            Invites, password resets and security alerts can’t be emailed until it is.
          </Notice>
        ) : null}
        <Section id="sender" title="Sender" layout="aside">
          <div className={styles.form}>
            <form.AppField name="from_address">
              {(field) => <field.Text label="From address" type="email" name="from-address" spellCheck={false} autoCapitalize="off" required placeholder="kubeify@example.com" />}
            </form.AppField>
            <form.AppField name="from_name">{(field) => <field.Text label="From name" name="from-name" placeholder="Kubeify" />}</form.AppField>
          </div>
        </Section>
        <Section id="delivery" title="Delivery" description="Use your own mail server (SMTP) or the Resend service." layout="aside">
          <div className={styles.form}>
            <form.AppField name="provider" listeners={{ onChange: () => setReplacing(false) }}>
              {(field) => (
                <field.Segments
                  label="Send with"
                  options={[
                    { value: "smtp", label: "SMTP" },
                    { value: "resend", label: "Resend" },
                  ]}
                />
              )}
            </form.AppField>
            {provider === "smtp" ? (
              <>
                <div className={styles.split}>
                  <form.AppField name="host">{(field) => <field.Text label="Mail server" name="smtp-host" mono spellCheck={false} autoCapitalize="off" required placeholder="smtp.example.com" />}</form.AppField>
                  <form.AppField name="port">{(field) => <field.Number label="Port" min={1} max={65535} name="smtp-port" format={{ useGrouping: false }} />}</form.AppField>
                </div>
                <form.AppField name="security">
                  {(field) => (
                    <field.Select
                      label="Encryption"
                      fallback="starttls"
                      options={[
                        { value: "starttls", label: "Upgrade after connecting (STARTTLS, usually port 587)" },
                        { value: "tls", label: "Always encrypted (TLS, usually port 465)" },
                        { value: "none", label: "None (local relays only)" },
                      ]}
                      name="smtp-security"
                    />
                  )}
                </form.AppField>
                <form.AppField name="username">{(field) => <field.Text label="Username" name="smtp-username" spellCheck={false} autoCapitalize="off" autoComplete="off" />}</form.AppField>
                <WriteOnly label="Password" isSet={secretSet} editing={replacing} onEdit={() => setReplacing(true)}>
                  <form.AppField name="password">
                    {(field) => (
                      <field.Text
                        label="Password"
                        description={secretSet ? "Replaces the stored password when you save." : "Stored encrypted. It’s never shown again."}
                        type="password"
                        name="smtp-password"
                        autoComplete="new-password"
                      />
                    )}
                  </form.AppField>
                </WriteOnly>
              </>
            ) : (
              <WriteOnly label="API key" isSet={secretSet} editing={replacing} onEdit={() => setReplacing(true)}>
                <form.AppField name="api_key">
                  {(field) => (
                    <field.Text
                      label="API key"
                      description={secretSet ? "Replaces the stored key when you save." : "Stored encrypted. It’s never shown again."}
                      type="password"
                      name="resend-api-key"
                      autoComplete="new-password"
                      required={!secretSet}
                    />
                  )}
                </form.AppField>
              </WriteOnly>
            )}
            <SaveBar primary dirty={dirty} pending={saving} />
          </div>
        </Section>
      </form>
      {configured ? <TestEmail /> : null}
      {configured ? (
        <Section id="remove-mail" title="Remove email settings" description="Kubeify stops sending email." layout="aside">
          <div>
            <DestructiveConfirm
              resourceName={data.provider ?? "smtp"}
              resourceKind="provider"
              actionLabel="Remove email settings"
              consequences={["Invites, password resets and alerts stop being emailed.", "The stored password or API key is deleted."]}
              onConfirm={async () => {
                await api.delete("/instance/mail")
                announce("Email settings removed")
                await reload()
              }}
            />
          </div>
        </Section>
      ) : null}
    </div>
  )
}

function TestEmail() {
  const me = useSignedInUser()
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null)
  const form = useAppForm({
    defaultValues: { to: me.email },
    onSubmit: async ({ value }) => {
      setResult(null)
      const to = value.to.trim()
      await api.post("/instance/mail/test", { to }).then(
        () => setResult({ ok: true, text: `Sent to ${to}.` }),
        (error: unknown) => setResult({ ok: false, text: errorMessage(error) }),
      )
    },
  })
  const testing = useSelector(form.store, (state) => state.isSubmitting)
  return (
    <Section id="test" title="Test email" description="Sends one now and shows what the provider said." layout="aside">
      <form
        className={styles.form}
        onSubmit={(event) => {
          event.preventDefault()
          void sendForm(form)
        }}
      >
        <form.AppField name="to">{(field) => <field.Text label="Send to" type="email" name="test-to" spellCheck={false} autoCapitalize="off" required />}</form.AppField>
        <div className={styles.formActions}>
          <Button type="submit" pending={testing}>
            Send test email
          </Button>
          {result ? (
            <span role="status">
              <Status tone={result.ok ? "success" : "danger"} label={result.text} />
            </span>
          ) : null}
        </div>
      </form>
    </Section>
  )
}
