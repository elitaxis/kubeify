import { useSelector } from "@tanstack/react-form"
import { useRef, useState } from "react"
import { clearFieldErrors, submitDialog, useAppForm } from "@/components/ui/app-form"
import { Copyable } from "@/components/ui/copyable"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { WriteOnly } from "@/features/instance/write-only"
import { api } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { ChannelKind, ChannelSaved, ChannelView, NotificationChannelSettings } from "@/lib/api/types"
import { kindOptions } from "./model"
import styles from "./notifications.module.css"

type Mode = { kind: "create"; orgId: string } | { kind: "edit"; channel: ChannelView }

function errorsFor(error: unknown) {
  const { bot_token, url, webhook_url, ...rest } = fieldErrors(error)
  return { ...rest, credential: bot_token ?? url ?? webhook_url }
}

// Adds or changes a channel. Credentials are write-only: an edit shows "Set" with Replace until the person types a new one.
// A generated signing secret is shown once, in the dialog's result step.
export function ChannelDialog({ mode, open, onOpenChange, onSaved }: { mode: Mode; open: boolean; onOpenChange: (open: boolean) => void; onSaved: () => void }) {
  const editing = mode.kind === "edit" ? mode.channel : null
  const [replacing, setReplacing] = useState(false)
  const [shownSecret, setShownSecret] = useState<string | null>(null)
  const issued = useRef(false)
  const form = useAppForm({
    defaultValues: {
      kind: (editing?.kind ?? "slack") as ChannelKind,
      name: editing?.name ?? "",
      address: editing?.address ?? "",
      chat_id: editing?.chat_id ?? "",
      // The bot token, webhook address or URL, by the channel's type.
      credential: "",
      signing_secret: "",
      rate_limit_per_minute: (editing?.rate_limit_per_minute ?? 30) as number | null,
    },
    onSubmit: async ({ value }) => {
      const body = { name: value.name.trim(), rate_limit_per_minute: value.rate_limit_per_minute, settings: settings(value) }
      const saved = editing
        ? await api.patch<ChannelSaved>(`/notification-channels/${editing.id}`, body)
        : await api.post<ChannelSaved>(`/orgs/${mode.kind === "create" ? mode.orgId : ""}/notification-channels`, { kind: value.kind, ...body })
      onSaved()
      issued.current = Boolean(saved.signing_secret)
      if (saved.signing_secret) setShownSecret(saved.signing_secret)
    },
  })
  const kind = useSelector(form.store, (state) => state.values.kind)
  const credentialSet = Boolean(editing?.credentials_set) && !replacing

  const settings = ({ kind, address, chat_id, credential, signing_secret }: typeof form.state.values): NotificationChannelSettings => {
    switch (kind) {
      case "email":
        return address.trim() !== (editing?.address ?? "") || !editing ? { address: address.trim() } : {}
      case "slack":
      case "discord":
        return credential ? { webhook_url: credential.trim() } : {}
      case "telegram": {
        const s: NotificationChannelSettings = {}
        if (credential) s.bot_token = credential.trim()
        if (!editing || chat_id.trim() !== (editing.chat_id ?? "")) s.chat_id = chat_id.trim()
        return s
      }
      case "webhook": {
        const s: NotificationChannelSettings = {}
        if (credential) s.url = credential.trim()
        if (signing_secret) s.signing_secret = signing_secret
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
        const result = await submitDialog(form, { errorsFor })
        // A generated signing secret is shown before the dialog closes.
        return result === undefined && issued.current ? false : result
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
            <form.AppField
              name="kind"
              listeners={{
                onChange: () => {
                  form.setFieldValue("credential", "")
                  clearFieldErrors(form)
                },
              }}
            >
              {(field) => <field.Select label="Type" name="channel-kind" options={kindOptions} fallback="slack" />}
            </form.AppField>
          ) : null}
          <form.AppField name="name">{(field) => <field.Text label="Name" name="channel-name" required autoComplete="off" placeholder={kind === "email" ? "Ops list" : "Deploys"} />}</form.AppField>
          {kind === "email" ? (
            <form.AppField name="address">
              {(field) => <field.Text label="Address" description="One address. Use a mailing list address to reach a team." type="email" name="channel-address" required spellCheck={false} autoCapitalize="off" />}
            </form.AppField>
          ) : (
            <WriteOnly label={credentialLabel} isSet={credentialSet} editing={replacing} onEdit={() => setReplacing(true)}>
              <form.AppField name="credential">
                {(field) => (
                  <field.Text
                    label={credentialLabel}
                    description={editing ? "Replaces the stored value when you save." : credentialHint}
                    type="password"
                    name="channel-credential"
                    mono
                    required={!editing}
                    autoComplete="new-password"
                    spellCheck={false}
                  />
                )}
              </form.AppField>
            </WriteOnly>
          )}
          {kind === "telegram" ? (
            <form.AppField name="chat_id">
              {(field) => <field.Text label="Chat ID" description="A number like -1001234567890, or @channelname." name="channel-chat" mono required spellCheck={false} />}
            </form.AppField>
          ) : null}
          {kind === "webhook" && !editing ? (
            <form.AppField name="signing_secret">
              {(field) => <field.Text label="Signing secret" description="Leave empty and Kubeify generates one, shown once." type="password" name="channel-signing" mono autoComplete="new-password" />}
            </form.AppField>
          ) : null}
          <form.AppField name="rate_limit_per_minute">
            {(field) => <field.Number label="Messages per minute" description="Bursts above this wait for the next minute." min={1} max={600} name="channel-rate" format={{ useGrouping: false }} />}
          </form.AppField>
        </>
      )}
    </TaskDialog>
  )
}
