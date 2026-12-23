"use client"

import type { Route } from "next"
import { useState } from "react"
import { KeepDraft } from "@/components/ui/keep-draft"
import { Button } from "@/components/ui/button"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { FormField, NumberField, Segmented, SelectInput, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { SaveBar } from "@/components/ui/save-bar"
import { startSave } from "@/components/ui/save-result"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { MailProviderKind, MailSettingsView, SmtpSecurity } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import { useSignedInUser } from "@/lib/session"
import styles from "@/features/shared/screens.module.css"
import { WriteOnly } from "./write-only"

const trail = [{ label: "Settings", href: "/settings" as Route }]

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
  const me = useSignedInUser()
  const configuredSmtp = data.configured ? data.smtp : null
  const [provider, setProvider] = useState<MailProviderKind>(data.configured ? (data.provider ?? "smtp") : "smtp")
  const [fromAddress, setFromAddress] = useState(data.from_address ?? "")
  const [fromName, setFromName] = useState(data.from_name ?? "")
  const [host, setHost] = useState(configuredSmtp?.host ?? "")
  const [port, setPort] = useState<number | null>(configuredSmtp?.port ?? 587)
  const [security, setSecurity] = useState<SmtpSecurity>(configuredSmtp?.security ?? "starttls")
  const [username, setUsername] = useState(configuredSmtp?.username ?? "")
  const [password, setPassword] = useState("")
  const [apiKey, setApiKey] = useState("")
  const [replacing, setReplacing] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [testTo, setTestTo] = useState(me.email)
  const [testResult, setTestResult] = useState<{ ok: boolean; text: string } | null>(null)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)

  const configured = data.configured
  const dirty =
    !configured ||
    provider !== data.provider ||
    fromAddress !== (data.from_address ?? "") ||
    fromName !== (data.from_name ?? "") ||
    (provider === "smtp"
      ? host !== (configuredSmtp?.host ?? "") || port !== (configuredSmtp?.port ?? 587) || security !== (configuredSmtp?.security ?? "starttls") || username !== (configuredSmtp?.username ?? "") || Boolean(password)
      : Boolean(apiKey))
  const secretSet = provider === "smtp" ? Boolean(data.smtp?.password_set) && data.provider === "smtp" : Boolean(data.resend_api_key_set) && data.provider === "resend"

  return (
    <div>
      <form
        onSubmit={async (event) => {
          event.preventDefault()
          setErrors({})
          const attempt = startSave(event)
          setSaving(true)
          try {
            const next = await api.put<MailSettingsView>("/instance/mail", {
              provider,
              from_address: fromAddress.trim(),
              from_name: fromName.trim() || null,
              smtp:
                provider === "smtp"
                  ? { host: host.trim(), port, security, username: username.trim() || null, ...(password ? { password } : {}) }
                  : null,
              resend: provider === "resend" ? (apiKey ? { api_key: apiKey } : {}) : null,
            })
            setCached("/instance/mail", next)
            setPassword("")
            setApiKey("")
            setReplacing(false)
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
        {!configured ? (
          <Notice tone="warning" title="Email isn’t set up">
            Invites, password resets and security alerts can’t be emailed until it is.
          </Notice>
        ) : null}
        <Section id="sender" title="Sender" layout="aside">
          <div className={styles.form}>
            <FormField label="From address" error={errors.from_address}>
              <TextInput type="email" name="from-address" spellCheck={false} autoCapitalize="off" required placeholder="kubeify@example.com" value={fromAddress} onValueChange={(value: string) => setFromAddress(value)} />
            </FormField>
            <FormField label="From name" error={errors.from_name}>
              <TextInput name="from-name" placeholder="Kubeify" value={fromName} onValueChange={(value: string) => setFromName(value)} />
            </FormField>
          </div>
        </Section>
        <Section id="delivery" title="Delivery" description="Use your own mail server (SMTP) or the Resend service." layout="aside">
          <div className={styles.form}>
            <FormField label="Send with">
              <Segmented
                aria-label="Send with"
                value={provider}
                onValueChange={(value) => {
                  setProvider(value === "resend" ? "resend" : "smtp")
                  setReplacing(false)
                }}
                options={[
                  { value: "smtp", label: "SMTP" },
                  { value: "resend", label: "Resend" },
                ]}
              />
            </FormField>
            {provider === "smtp" ? (
              <>
                <div className={styles.split}>
                  <FormField label="Mail server" error={errors.host}>
                    <TextInput name="smtp-host" mono spellCheck={false} autoCapitalize="off" required placeholder="smtp.example.com" value={host} onValueChange={(value: string) => setHost(value)} />
                  </FormField>
                  <FormField label="Port" error={errors.port}>
                    <NumberField value={port} onValueChange={(value: number | null) => setPort(value)} min={1} max={65535} name="smtp-port" format={{ useGrouping: false }} />
                  </FormField>
                </div>
                <FormField label="Encryption">
                  <SelectInput
                    options={[
                      { value: "starttls", label: "Upgrade after connecting (STARTTLS, usually port 587)" },
                      { value: "tls", label: "Always encrypted (TLS, usually port 465)" },
                      { value: "none", label: "None (local relays only)" },
                    ]}
                    value={security}
                    onValueChange={(value) => setSecurity((value ?? "starttls") as SmtpSecurity)}
                    name="smtp-security"
                  />
                </FormField>
                <FormField label="Username" error={errors.username}>
                  <TextInput name="smtp-username" spellCheck={false} autoCapitalize="off" autoComplete="off" value={username} onValueChange={(value: string) => setUsername(value)} />
                </FormField>
                <WriteOnly label="Password" isSet={secretSet} editing={replacing} onEdit={() => setReplacing(true)}>
                  <FormField label="Password" description={secretSet ? "Replaces the stored password when you save." : "Stored encrypted. It’s never shown again."} error={errors.password}>
                    <TextInput type="password" name="smtp-password" autoComplete="new-password" value={password} onValueChange={(value: string) => setPassword(value)} />
                  </FormField>
                </WriteOnly>
              </>
            ) : (
              <WriteOnly label="API key" isSet={secretSet} editing={replacing} onEdit={() => setReplacing(true)}>
                <FormField label="API key" description={secretSet ? "Replaces the stored key when you save." : "Stored encrypted. It’s never shown again."} error={errors.api_key}>
                  <TextInput type="password" name="resend-api-key" autoComplete="new-password" required={!secretSet} value={apiKey} onValueChange={(value: string) => setApiKey(value)} />
                </FormField>
              </WriteOnly>
            )}
            <SaveBar primary dirty={dirty} pending={saving} />
          </div>
        </Section>
      </form>
      {configured ? (
        <Section id="test" title="Test email" description="Sends one now and shows what the provider said." layout="aside">
          <form
            className={styles.form}
            onSubmit={async (event) => {
              event.preventDefault()
              setTestResult(null)
              setTesting(true)
              try {
                await api.post("/instance/mail/test", { to: testTo.trim() })
                setTestResult({ ok: true, text: `Sent to ${testTo.trim()}.` })
              } catch (caught) {
                setTestResult({ ok: false, text: errorMessage(caught) })
              } finally {
                setTesting(false)
              }
            }}
          >
            <FormField label="Send to">
              <TextInput type="email" name="test-to" spellCheck={false} autoCapitalize="off" required value={testTo} onValueChange={(value: string) => setTestTo(value)} />
            </FormField>
            <div className={styles.formActions}>
              <Button type="submit" pending={testing}>
                Send test email
              </Button>
              {testResult ? (
                <span role="status">
                  <Status tone={testResult.ok ? "success" : "danger"} label={testResult.text} />
                </span>
              ) : null}
            </div>
          </form>
        </Section>
      ) : null}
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
