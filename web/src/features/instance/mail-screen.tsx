"use client"

import type { Route } from "next"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { ConfirmDialog, DestructiveConfirm } from "@/components/ui/dialog"
import { DataTable } from "@/components/ui/data-table"
import { FormField, NumberField, Segmented, SelectInput, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { MailProviderKind, MailSettingsView, RotateKeysResponse, SmtpSecurity } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import { useSignedInUser } from "@/lib/session"
import styles from "@/features/shared/screens.module.css"
import instanceStyles from "./instance.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]

export function MailScreen() {
  return (
    <>
      <PageHeader title="Mail" trail={trail} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <MailSettings />
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}

function WriteOnly({ label, isSet, editing, onEdit, children }: { label: string; isSet: boolean; editing: boolean; onEdit: () => void; children: React.ReactNode }) {
  if (editing || !isSet) return <>{children}</>
  return (
    <div className={instanceStyles.secret}>
      <span className={instanceStyles.secretLabel}>{label}</span>
      <span className={instanceStyles.secretValue}>
        <Status tone="success" label="Set" />
        <Button size="sm" onClick={onEdit}>
          Replace
        </Button>
      </span>
    </div>
  )
}

function MailSettings() {
  const mail = useApi<MailSettingsView>("/instance/mail")
  if (mail.error) return <LoadError error={mail.error} onRetry={() => mail.reload()} what="mail settings" />
  if (!mail.data) return <SkeletonLines lines={6} label="Loading mail settings…" />
  return <MailForm key={JSON.stringify(mail.data)} data={mail.data} reload={() => mail.reload()} />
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

  const configured = data.configured
  const secretSet = provider === "smtp" ? Boolean(data.smtp?.password_set) && data.provider === "smtp" : Boolean(data.resend_api_key_set) && data.provider === "resend"

  return (
    <div>
      {!configured ? (
        <Notice tone="warning" title="Mail isn’t set up">
          Invites, password resets and security alerts can’t be emailed until it is.
        </Notice>
      ) : null}
      <form
        onSubmit={async (event) => {
          event.preventDefault()
          setErrors({})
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
            notify.success("Mail settings saved")
          } catch (caught) {
            const byField = fieldErrors(caught)
            setErrors(byField)
            if (Object.keys(byField).length === 0) notify.error("Couldn’t save mail settings", { description: errorMessage(caught) })
          }
        }}
      >
        <Section id="sender" title="Sender" description="Who the email comes from." layout="aside">
          <div className={styles.form}>
            <FormField label="From address" error={errors.from_address}>
              <TextInput type="email" name="from-address" spellCheck={false} autoCapitalize="off" required placeholder="kubeify@example.com" value={fromAddress} onValueChange={(value: string) => setFromAddress(value)} />
            </FormField>
            <FormField label="From name" error={errors.from_name}>
              <TextInput name="from-name" placeholder="Kubeify" value={fromName} onValueChange={(value: string) => setFromName(value)} />
            </FormField>
          </div>
        </Section>
        <Section id="delivery" title="Delivery" description="SMTP works with any mail server; Resend is an email API." layout="aside">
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
                  <FormField label="Host" error={errors.host}>
                    <TextInput name="smtp-host" mono spellCheck={false} autoCapitalize="off" required placeholder="smtp.example.com" value={host} onValueChange={(value: string) => setHost(value)} />
                  </FormField>
                  <FormField label="Port" error={errors.port}>
                    <NumberField value={port} onValueChange={(value: number | null) => setPort(value)} min={1} max={65535} name="smtp-port" format={{ useGrouping: false }} />
                  </FormField>
                </div>
                <FormField label="Security">
                  <SelectInput
                    options={[
                      { value: "starttls", label: "STARTTLS (usually port 587)" },
                      { value: "tls", label: "TLS (usually port 465)" },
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
            <div className={styles.formActions}>
              <Button type="submit" variant="primary">
                Save
              </Button>
            </div>
          </div>
        </Section>
      </form>
      {configured ? (
        <Section id="test" title="Test" description="Sends a message right away and reports what the provider said." layout="aside">
          <form
            className={styles.form}
            onSubmit={async (event) => {
              event.preventDefault()
              setTestResult(null)
              try {
                await api.post("/instance/mail/test", { to: testTo.trim() })
                setTestResult({ ok: true, text: `Sent to ${testTo.trim()}.` })
              } catch (caught) {
                setTestResult({ ok: false, text: errorMessage(caught) })
              }
            }}
          >
            <FormField label="Send to">
              <TextInput type="email" name="test-to" spellCheck={false} autoCapitalize="off" required value={testTo} onValueChange={(value: string) => setTestTo(value)} />
            </FormField>
            <div className={styles.formActions}>
              <Button type="submit">Send test email</Button>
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
        <Section id="remove-mail" title="Remove mail settings" description="Kubeify stops sending email." layout="aside">
          <div>
            <DestructiveConfirm
              resourceName={data.provider ?? "smtp"}
              resourceKind="provider"
              actionLabel="Remove mail settings"
              consequences={["Invites, password resets and alerts stop being emailed.", "The stored password or API key is deleted."]}
              onConfirm={async () => {
                await api.delete("/instance/mail")
                notify.success("Mail settings removed")
                await reload()
              }}
            />
          </div>
        </Section>
      ) : null}
    </div>
  )
}

export function KeysScreen() {
  const [confirming, setConfirming] = useState(false)
  const [result, setResult] = useState<RotateKeysResponse | null>(null)
  return (
    <>
      <PageHeader title="Encryption keys" trail={trail} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <Section id="rotate" title="Rotate data keys" description="Stored secrets are encrypted with data keys, which are wrapped by the master key." layout="aside">
            <div className={instanceStyles.result}>
              <p className={styles.muted}>Rotating creates new data keys for new writes. Existing secrets stay readable; nothing goes offline.</p>
              <div>
                <Button onClick={() => setConfirming(true)}>Rotate keys</Button>
              </div>
              {result ? (
                <DataTable
                  label="Rotated keys"
                  dense
                  rows={result.rotated}
                  rowKey={(row) => `${row.owner}-${row.version}`}
                  columns={[
                    { key: "owner", header: "Key", cell: (row) => row.owner, mono: true },
                    { key: "version", header: "New version", cell: (row) => row.version, align: "end" },
                  ]}
                  empty="No keys needed rotating."
                />
              ) : null}
            </div>
          </Section>
          <Section id="master-key" title="Master key" description="Lives on the server, never in the database." layout="aside">
            <p className={styles.muted}>
              To replace it, point <span className="mono">secrets.master_key_file</span> at the new key on the host and list the old one in{" "}
              <span className="mono">secrets.previous_master_key_files</span>.
            </p>
          </Section>
          <ConfirmDialog
            open={confirming}
            onOpenChange={setConfirming}
            title="Rotate data keys?"
            description="New secrets will use the new keys. Existing secrets keep working. This is recorded in the audit log."
            confirmLabel="Rotate keys"
            onConfirm={async () => {
              const response = await api.post<RotateKeysResponse>("/instance/keys/rotate")
              setResult(response)
              notify.success(response.rotated.length === 1 ? "Rotated 1 key" : `Rotated ${response.rotated.length} keys`)
            }}
          />
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}
