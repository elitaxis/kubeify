"use client"

import { useState } from "react"
import { TaskDialog } from "@/components/ui/dialog"
import { FormField, TextInput } from "@/components/ui/forms"
import { announce } from "@/components/ui/announce"
import { api, ApiError } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { ProjectDetail } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { slugify } from "@/lib/format"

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
  const [name, setName] = useState("")
  const [slug, setSlug] = useState("")
  const [description, setDescription] = useState("")
  const [environments, setEnvironments] = useState("production")
  const [errors, setErrors] = useState<Record<string, string>>({})

  const reset = () => {
    setName("")
    setSlug("")
    setDescription("")
    setEnvironments("production")
    setErrors({})
  }

  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) reset()
        onOpenChange(next)
      }}
      title="New project"
      submitLabel="Create project"
      onSubmit={async () => {
        setErrors({})
        try {
          const detail = await api.post<ProjectDetail>(`/orgs/${orgId}/projects`, {
            name: name.trim(),
            slug: slug.trim() || null,
            description: description.trim(),
            environments: environments
              .split(",")
              .map((item) => item.trim())
              .filter(Boolean),
          })
          await invalidate(`/orgs/${orgId}/projects`)
          announce(`Created ${detail.project.name}`)
          reset()
          onCreated(detail.project)
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (caught instanceof ApiError && caught.code === "already_exists") byField.slug ??= "A project with this short name already exists."
          setErrors(byField)
          if (Object.keys(byField).length > 0) return { refused: caught }
          throw caught
        }
      }}
    >
      <FormField label="Name" error={errors.name}>
        <TextInput name="project-name" required value={name} onValueChange={(value: string) => setName(value)} autoFocus />
      </FormField>
      <FormField label="Short name" description="Used in web addresses and commands. Leave empty to use the name." error={errors.slug}>
        <TextInput name="project-slug" mono spellCheck={false} autoCapitalize="off" placeholder={slugify(name) || "my-project"} value={slug} onValueChange={(value: string) => setSlug(value)} />
      </FormField>
      <FormField label="Description" error={errors.description}>
        <TextInput name="project-description" value={description} onValueChange={(value: string) => setDescription(value)} />
      </FormField>
      <FormField label="Environments" description="Keep “production” for your live app. To add a separate place for testing, enter “production, testing”." error={errors.environments}>
        <TextInput name="project-environments" spellCheck={false} autoCapitalize="off" value={environments} onValueChange={(value: string) => setEnvironments(value)} />
      </FormField>
    </TaskDialog>
  )
}
