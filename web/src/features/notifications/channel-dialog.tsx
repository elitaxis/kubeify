"use client"

import { useState } from "react"
import { Copyable } from "@/components/ui/copyable"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { FormField, NumberField, SelectInput, TextInput } from "@/components/ui/forms"
import { WriteOnly } from "@/features/instance/write-only"
import { api, ApiError } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { ChannelKind, ChannelSaved, ChannelView, NotificationChannelSettings } from "@/lib/api/types"
import { kindOptions } from "./model"
import styles from "./notifications.module.css"

type Mode = { kind: "create"; orgId: string } | { kind: "edit"; channel: ChannelView }

// Adds or changes a channel. Credentials are write-only: an edit shows "Set" with Replace until the person types a new one.
// A generated signing secret is shown once, in the dialog's result step.
export function ChannelDialog({ mode, open, onOpenChange, onSaved }: { mode: Mode; open: boolean; onOpenChange: (open: boolean) => void; onSaved: () => void }) {
  const editing = mode.kind === "edit" ? mode.channel : null
  const [kind, setKind] = useState<ChannelKind>(editing?.kind ?? "slack")
  const [name, setName] = useState(editing?.name ?? "")
  const [address, setAddress] = useState(editing?.address ?? "")
  const [chatId, setChatId] = useState(editing?.chat_id ?? "")
  const [secret, setSecret] = useState("")
  const [signing, setSigning] = useState("")
  const [replacing, setReplacing] = useState(false)
  const [rate, setRate] = useState<number | null>(editing?.rate_limit_per_minute ?? 30)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [shownSecret, setShownSecret] = useState<string | null>(null)

  const credentialSet = Boolean(editing?.credentials_set) && !replacing
  const err = (field: string) => errors[field] ?? errors[`settings/${field}`]

  const settings = (): NotificationChannelSettings => {
    switch (kind) {
      case "email":
        return address.trim() !== (editing?.address ?? "") || !editing ? { address: address.trim() } : {}
      case "slack":
      case "discord":
        return secret ? { webhook_url: secret.trim() } : {}
      case "telegram": {
        const s: NotificationChannelSettings = {}
        if (secret) s.bot_token = secret.trim()
        if (!editing || chatId.trim() !== (editing.chat_id ?? "")) s.chat_id = chatId.trim()
        return s
      }
      case "webhook": {
        const s: NotificationChannelSettings = {}
        if (secret) s.url = secret.trim()
        if (signing) s.signing_secret = signing
        return s
      }
    }
  }

  const credentialLabel = kind === "telegram" ? "Bot token" : kind === "webhook" ? "URL" : "Webhook URL"
  const credentialHint =
    kind === "slack"
      ? "Create an incoming webhook in Slack and paste its address: https://hooks.slack.com/services/…"
      : kind === "discord"
        ? "In Discord, open Server settings, Integrations, Webhooks and paste the address: https://discord.com/api/webhooks/…"
        : kind === "telegram"
          ? "Get it from @BotFather in Telegram, and add the bot to the chat first."
          : "The address that receives each message as signed JSON. Internal and cloud metadata addresses are refused."

  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setShownSecret(null)
        onOpenChange(next)
      }}
      title={editing ? `Edit ${editing.name}` : "Add channel"}
      description={editing ? undefined : "Choose which events it receives once it’s added."}
      submitLabel={editing ? "Save" : "Add channel"}
      footer={shownSecret ? <DialogDone /> : undefined}
      onSubmit={async () => {
        setErrors({})
        try {
          const body = editing
            ? { name: name.trim(), rate_limit_per_minute: rate, settings: settings() }
            : { kind, name: name.trim(), rate_limit_per_minute: rate, settings: settings() }
          const saved = editing
            ? await api.patch<ChannelSaved>(`/notification-channels/${editing.id}`, body)
            : await api.post<ChannelSaved>(`/orgs/${mode.kind === "create" ? mode.orgId : ""}/notification-channels`, body)
          onSaved()
          if (saved.signing_secret) {
            setShownSecret(saved.signing_secret)
            return false
          }
          return true
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length > 0 && caught instanceof ApiError) {
            setErrors(byField)
            return { refused: caught }
          }
          throw caught
        }
      }}
    >
      {shownSecret ? (
        <div className={styles.secret}>
          <p>Copy this signing secret now. It isn’t shown again. The receiver checks the X-Kubeify-Signature header with it.</p>
          <Copyable value={shownSecret} label="signing secret" variant="block" />
        </div>
      ) : (
        <>
          {!editing ? (
            <FormField label="Type">
              <SelectInput
                name="channel-kind"
                options={kindOptions}
                value={kind}
                onValueChange={(value) => {
                  setKind((value ?? "slack") as ChannelKind)
                  setSecret("")
                  setErrors({})
                }}
              />
            </FormField>
          ) : null}
          <FormField label="Name" error={err("name")}>
            <TextInput name="channel-name" required autoComplete="off" placeholder={kind === "email" ? "Ops list" : "Deploys"} value={name} onValueChange={(value: string) => setName(value)} />
          </FormField>
          {kind === "email" ? (
            <FormField label="Address" description="One address. Use a mailing list address to reach a team." error={err("address")}>
              <TextInput type="email" name="channel-address" required spellCheck={false} autoCapitalize="off" value={address} onValueChange={(value: string) => setAddress(value)} />
            </FormField>
          ) : (
            <WriteOnly label={credentialLabel} isSet={credentialSet} editing={replacing} onEdit={() => setReplacing(true)}>
              <FormField
                label={credentialLabel}
                description={editing ? "Replaces the stored value when you save." : credentialHint}
                error={err(kind === "telegram" ? "bot_token" : kind === "webhook" ? "url" : "webhook_url")}
              >
                <TextInput
                  type="password"
                  name="channel-credential"
                  mono
                  required={!editing}
                  autoComplete="new-password"
                  spellCheck={false}
                  value={secret}
                  onValueChange={(value: string) => setSecret(value)}
                />
              </FormField>
            </WriteOnly>
          )}
          {kind === "telegram" ? (
            <FormField label="Chat ID" description="A number like -1001234567890, or @channelname." error={err("chat_id")}>
              <TextInput name="channel-chat" mono required spellCheck={false} value={chatId} onValueChange={(value: string) => setChatId(value)} />
            </FormField>
          ) : null}
          {kind === "webhook" && !editing ? (
            <FormField label="Signing secret" description="Leave empty and Kubeify generates one, shown once." error={err("signing_secret")}>
              <TextInput type="password" name="channel-signing" mono autoComplete="new-password" value={signing} onValueChange={(value: string) => setSigning(value)} />
            </FormField>
          ) : null}
          <FormField label="Messages per minute" description="Bursts above this wait for the next minute." error={err("rate_limit_per_minute")}>
            <NumberField value={rate} onValueChange={(value: number | null) => setRate(value)} min={1} max={600} name="channel-rate" format={{ useGrouping: false }} />
          </FormField>
        </>
      )}
    </TaskDialog>
  )
}
