import { useSelector } from "@tanstack/react-form"
import { useState } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { TaskDialog } from "@/components/ui/dialog"
import { WriteOnly } from "@/features/instance/write-only"
import { api, type ChatSettings, type ChatSettingsInput } from "@/lib/api"
import { setCached } from "@/lib/data"
import { thinkingLevels } from "./thinking-picker"

export const settingsKey = "/account/ai"

export function hasModel(settings: ChatSettings) {
  return Boolean(settings.model && (settings.provider === "openrouter" ? settings.has_api_key : settings.base_url))
}

export function ModelSettings({ settings, close }: { settings: ChatSettings; close: () => void }) {
  const [keyAction, setKeyAction] = useState<"keep" | "replace" | "remove">("keep")
  const form = useAppForm({
    defaultValues: { provider: settings.provider, base_url: settings.base_url ?? "", model: settings.model, thinking: settings.thinking ?? "off", api_key: "" },
    onSubmit: async ({ value }) => {
      const body: ChatSettingsInput = {
        provider: value.provider,
        model: value.model.trim(),
        base_url: compatible ? value.base_url.trim() : null,
        api_key: value.api_key.trim() || undefined,
        clear_api_key: removing,
        thinking: value.thinking,
      }
      setCached(settingsKey, await api.put<ChatSettings>(settingsKey, body))
    },
  })
  const { provider, base_url: baseUrl, model, api_key: apiKey } = useSelector(form.store, (state) => state.values)
  const compatible = provider === "openai_compatible"
  const normalizedUrl = URL.canParse(baseUrl) ? new URL(baseUrl).href.replace(/\/+$/, "") : undefined
  const sameEndpoint = provider === settings.provider && (!compatible || normalizedUrl === settings.base_url)
  const stored = sameEndpoint && settings.has_api_key
  const removing = stored && keyAction === "remove"
  const required = (!compatible && !stored) || keyAction === "replace"

  // Credentials belong to one endpoint. Even an unsaved replacement must never follow a change of destination.
  function resetKey() {
    form.setFieldValue("api_key", "")
    setKeyAction("keep")
  }

  return (
    <TaskDialog
      open
      onOpenChange={(open) => { if (!open) close() }}
      title="Model settings"
      description="Applies to your account. Your provider receives the chat and any app or server details the assistant looks up with your permissions."
      submitLabel="Save settings"
      submitDisabled={!model.trim() || (compatible && !baseUrl.trim()) || (required && !apiKey.trim())}
      // What the server refuses is said above the buttons.
      onSubmit={() => submitDialog(form, { errorsFor: () => ({}) })}
    >
      <form.AppField name="provider" listeners={{ onChange: resetKey }}>
        {(field) => <field.Radio label="Provider" options={[{ value: "openrouter", label: "OpenRouter" }, { value: "openai_compatible", label: "OpenAI-compatible endpoint" }]} />}
      </form.AppField>
      {compatible ? (
        <form.AppField name="base_url" listeners={{ onChange: resetKey }}>
          {(field) => (
            <field.Text
              label="Service address (base URL)"
              description="A public HTTPS address, or one your Kubeify admin trusts. Kubeify adds /chat/completions to it."
              mono
              required
              type="url"
              placeholder="https://api.example.com/v1"
              maxLength={2048}
            />
          )}
        </form.AppField>
      ) : null}
      <form.AppField name="model">
        {(field) => (
          <field.Text
            label="Model ID"
            description="Copy the exact ID from your provider’s model list."
            mono
            required
            maxLength={200}
            spellCheck={false}
            placeholder={compatible ? "model-id" : "provider/model-id"}
          />
        )}
      </form.AppField>
      <form.AppField name="thinking">
        {(field) => (
          <field.Segments
            label="Thinking"
            description="How long the model reasons before answering. More is slower and costs more; models that can’t reason ignore it."
            options={thinkingLevels.map(({ value, label }) => ({ value, label }))}
          />
        )}
      </form.AppField>
      {settings.has_api_key && !sameEndpoint ? <p>Saving a different endpoint discards the previous key.</p> : null}
      {removing ? (
        <p>Saving removes the stored API key.{compatible ? "" : " You’ll need a new key to use OpenRouter."}</p>
      ) : (
        <WriteOnly label="API key" isSet={stored} editing={keyAction === "replace"} onEdit={() => setKeyAction("replace")} onRemove={() => setKeyAction("remove")}>
          <form.AppField name="api_key">
            {(field) => (
              <field.Text
                label="API key"
                description={keyAction === "replace" ? "Enter the replacement key." : compatible ? "Leave empty if the service doesn’t need a key." : "Required for OpenRouter."}
                type="password"
                autoComplete="new-password"
                maxLength={4096}
                required={required}
              />
            )}
          </form.AppField>
        </WriteOnly>
      )}
    </TaskDialog>
  )
}
