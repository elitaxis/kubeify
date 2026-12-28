import { useSelector } from "@tanstack/react-form"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { TaskDialog } from "@/components/ui/dialog"
import { announce } from "@/components/ui/announce"
import { api, ApiError } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { Environment } from "@/lib/api/types"
import { slugify } from "@/lib/format"

const defaultValues = { name: "", slug: "", protected: false }

// A taken name comes without a field: it's the short name that has to differ.
export function environmentErrors(error: unknown) {
  const byField = fieldErrors(error)
  if (error instanceof ApiError && error.code === "already_exists") byField.slug ??= "An environment with this short name already exists in this project."
  return byField
}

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
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      const created = await api.post<Environment>(`/projects/${projectId}/environments`, { name: value.name.trim(), slug: value.slug.trim() || null, protected: value.protected })
      announce(`Created ${created.name}`)
      await onCreated(created)
    },
  })
  const name = useSelector(form.store, (state) => state.values.name)
  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) form.reset()
        onOpenChange(next)
      }}
      title="New environment"
      submitLabel="Create environment"
      submitDisabled={!name.trim()}
      onSubmit={() => submitDialog(form, { errorsFor: environmentErrors })}
    >
      <form.AppField name="name">{(field) => <field.Text label="Name" name="environment-name" required autoFocus />}</form.AppField>
      <form.AppField name="slug">
        {(field) => (
          <field.Text
            label="Short name"
            description="Used in web addresses and commands. Leave empty to use the name."
            name="environment-slug"
            mono
            spellCheck={false}
            autoCapitalize="off"
            placeholder={slugify(name) || "staging"}
          />
        )}
      </form.AppField>
      <form.AppField name="protected">
        {(field) => <field.Switch label="Protected" description="Deploys and rollbacks wait for approval. Choose who approves in the environment’s deploy controls." />}
      </form.AppField>
    </TaskDialog>
  )
}
