"use client"

import { useState } from "react"
import { TaskDialog } from "@/components/ui/dialog"
import { FormField, SwitchField, TextInput } from "@/components/ui/forms"
import { announce } from "@/components/ui/announce"
import { api, ApiError } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { Environment } from "@/lib/api/types"
import { slugify } from "@/lib/format"

// The one "New environment" dialog: the canvas's environment switcher ("New environment…", which then
// switches to it) and Project settings → Environments both open it. Each opening starts empty.
export function NewEnvironmentDialog({
  projectId,
  open,
  onOpenChange,
  onCreated,
}: {
  projectId: string
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated: (environment: Environment) => Promise<void> | void
}) {
  const [name, setName] = useState("")
  const [slug, setSlug] = useState("")
  const [isProtected, setProtected] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) {
      setName("")
      setSlug("")
      setProtected(false)
      setErrors({})
    }
  }
  return (
    <TaskDialog
      open={open}
      onOpenChange={onOpenChange}
      title="New environment"
      submitLabel="Create environment"
      submitDisabled={!name.trim()}
      onSubmit={async () => {
        setErrors({})
        try {
          const created = await api.post<Environment>(`/projects/${projectId}/environments`, { name: name.trim(), slug: slug.trim() || null, protected: isProtected })
          announce(`Created ${created.name}`)
          await onCreated(created)
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (caught instanceof ApiError && caught.code === "already_exists") byField.slug ??= "An environment with this short name already exists in this project."
          setErrors(byField)
          if (Object.keys(byField).length > 0) return { refused: caught }
          throw caught
        }
      }}
    >
      <FormField label="Name" error={errors.name}>
        <TextInput name="environment-name" required value={name} onValueChange={(value: string) => setName(value)} autoFocus />
      </FormField>
      <FormField label="Short name" description="Used in web addresses and commands. Leave empty to use the name." error={errors.slug}>
        <TextInput name="environment-slug" mono spellCheck={false} autoCapitalize="off" placeholder={slugify(name) || "staging"} value={slug} onValueChange={(value: string) => setSlug(value)} />
      </FormField>
      <SwitchField
        label="Protected"
        description="Deploys and rollbacks wait for approval. Choose who approves in the environment’s deploy controls."
        checked={isProtected}
        onCheckedChange={(checked: boolean) => setProtected(checked)}
      />
    </TaskDialog>
  )
}
