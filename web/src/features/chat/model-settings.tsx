"use client"

import { useState } from "react"
import { TaskDialog } from "@/components/ui/dialog"
import { FormField, RadioField, Segmented, TextInput } from "@/components/ui/forms"
import { WriteOnly } from "@/features/instance/write-only"
import { api, type ChatSettings, type ChatSettingsInput } from "@/lib/api"
import { setCached } from "@/lib/data"
import { thinkingLevels } from "./thinking-picker"

export const settingsKey = "/account/ai"

export function hasModel(settings: ChatSettings) {
  return Boolean(settings.model && (settings.provider === "openrouter" ? settings.has_api_key : settings.base_url))
}

export function ModelSettings({ settings, close }: { settings: ChatSettings; close: () => void }) {
  const [provider, setProvider] = useState(settings.provider)
  const [baseUrl, setBaseUrl] = useState(settings.base_url ?? "")
  const [model, setModel] = useState(settings.model)
  const [thinking, setThinking] = useState(settings.thinking ?? "off")
  const [apiKey, setApiKey] = useState("")
  const [keyAction, setKeyAction] = useState<"keep" | "replace" | "remove">("keep")
  const compatible = provider === "openai_compatible"
  const normalizedUrl = URL.canParse(baseUrl) ? new URL(baseUrl).href.replace(/\/+$/, "") : undefined
  const sameEndpoint = provider === settings.provider && (!compatible || normalizedUrl === settings.base_url)
  const stored = sameEndpoint && settings.has_api_key
  const removing = stored && keyAction === "remove"
  const required = (!compatible && !stored) || keyAction === "replace"

  // Credentials belong to one endpoint. Even an unsaved replacement must never follow a change of destination.
  function resetKey() {
    setApiKey("")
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
      onSubmit={async () => {
        const body: ChatSettingsInput = {
          provider,
          model: model.trim(),
          base_url: compatible ? baseUrl.trim() : null,
          api_key: apiKey.trim() || undefined,
          clear_api_key: removing,
          thinking,
        }
        setCached(settingsKey, await api.put<ChatSettings>(settingsKey, body))
      }}
    >
      <RadioField
        label="Provider"
        value={provider}
        options={[{ value: "openrouter", label: "OpenRouter" }, { value: "openai_compatible", label: "OpenAI-compatible endpoint" }]}
        onValueChange={(next) => {
          setProvider(next === "openrouter" ? next : "openai_compatible")
          resetKey()
        }}
      />
      {compatible ? (
        <FormField label="Service address (base URL)" description="A public HTTPS address, or one your Kubeify admin trusts. Kubeify adds /chat/completions to it.">
          <TextInput
            mono required type="url" placeholder="https://api.example.com/v1" maxLength={2048} value={baseUrl}
            onValueChange={(value: string) => {
              setBaseUrl(value)
              resetKey()
            }}
          />
        </FormField>
      ) : null}
      <FormField label="Model ID" description="Copy the exact ID from your provider’s model list.">
        <TextInput mono required maxLength={200} value={model} onValueChange={setModel} spellCheck={false} placeholder={compatible ? "model-id" : "provider/model-id"} />
      </FormField>
      <FormField label="Thinking" description="How long the model reasons before answering. More is slower and costs more; models that can’t reason ignore it.">
        <Segmented
          aria-label="Thinking"
          value={thinking}
          onValueChange={(next) => {
            const level = thinkingLevels.find((item) => item.value === next)
            if (level) setThinking(level.value)
          }}
          options={thinkingLevels.map(({ value, label }) => ({ value, label }))}
        />
      </FormField>
      {settings.has_api_key && !sameEndpoint ? <p>Saving a different endpoint discards the previous key.</p> : null}
      {removing ? (
        <p>Saving removes the stored API key.{compatible ? "" : " You’ll need a new key to use OpenRouter."}</p>
      ) : (
        <WriteOnly label="API key" isSet={stored} editing={keyAction === "replace"} onEdit={() => setKeyAction("replace")} onRemove={() => setKeyAction("remove")}>
          <FormField label="API key" description={keyAction === "replace" ? "Enter the replacement key." : compatible ? "Leave empty if the service doesn’t need a key." : "Required for OpenRouter."}>
            <TextInput type="password" autoComplete="new-password" maxLength={4096} required={required} value={apiKey} onValueChange={setApiKey} />
          </FormField>
        </WriteOnly>
      )}
    </TaskDialog>
  )
}
