import { useSelector } from "@tanstack/react-form"
import { announce } from "@/components/ui/announce"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { TaskDialog } from "@/components/ui/dialog"
import { api, ApiError } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { ProjectDetail } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { slugify } from "@/lib/format"

const defaultValues = { name: "", slug: "", description: "", environments: "production" }

// A taken name comes without a field: it's the short name that has to differ.
export function projectErrors(error: unknown) {
  const byField = fieldErrors(error)
  if (error instanceof ApiError && error.code === "already_exists") byField.slug ??= "A project with this short name already exists."
  return byField
}

export function NewProjectDialog({
  orgId,
  open,
  onOpenChange,
  onCreated,
}: {
  orgId: string
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated: (project: ProjectDetail["project"]) => void
}) {
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      const { project } = await api.post<ProjectDetail>(`/orgs/${orgId}/projects`, {
        name: value.name.trim(),
        slug: value.slug.trim() || null,
        description: value.description.trim(),
        environments: value.environments
          .split(",")
          .map((item) => item.trim())
          .filter(Boolean),
      })
      await invalidate(`/orgs/${orgId}/projects`)
      announce(`Created ${project.name}`)
      form.reset()
      onCreated(project)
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
      title="New project"
      submitLabel="Create project"
      onSubmit={() => submitDialog(form, { errorsFor: projectErrors })}
    >
      <form.AppField name="name">{(field) => <field.Text label="Name" name="project-name" required autoFocus />}</form.AppField>
      <form.AppField name="slug">
        {(field) => (
          <field.Text
            label="Short name"
            description="Used in web addresses and commands. Leave empty to use the name."
            name="project-slug"
            mono
            spellCheck={false}
            autoCapitalize="off"
            placeholder={slugify(name) || "my-project"}
          />
        )}
      </form.AppField>
      <form.AppField name="description">{(field) => <field.Text label="Description" name="project-description" />}</form.AppField>
      <form.AppField name="environments">
        {(field) => (
          <field.Text
            label="Environments"
            description="Keep “production” for your live app. To add a separate place for testing, enter “production, testing”."
            name="project-environments"
            spellCheck={false}
            autoCapitalize="off"
          />
        )}
      </form.AppField>
    </TaskDialog>
  )
}
