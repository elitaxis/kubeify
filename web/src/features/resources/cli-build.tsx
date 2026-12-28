import { useState } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { Copyable } from "@/components/ui/copyable"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { FormField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { ReauthCancelled, useReauth } from "@/features/account/reauth"
import { api } from "@/lib/api"
import type { CreatedToken } from "@/lib/api/types"
import { CLI_BUILD_PERMISSIONS, cliBuildCommands } from "./cli-build-model"

// A token that can only build and deploy this resource, for CI.
export function CliBuildTokenDialog({ resourceId, resourceName, onClose }: { resourceId: string; resourceName: string; onClose: () => void }) {
  const reauth = useReauth()
  const [created, setCreated] = useState<CreatedToken | null>(null)
  const form = useAppForm({
    defaultValues: { expires_in_days: "90" },
    onSubmit: async ({ value }) => {
      try {
        const result = await reauth.run((proof) =>
          api.post<CreatedToken>("/me/tokens", {
            name: `${resourceName} kubeify build`,
            permissions: CLI_BUILD_PERMISSIONS,
            resource_id: resourceId,
            expires_in_days: Number(value.expires_in_days),
            ...proof,
          }),
        )
        setCreated(result)
      } catch (caught) {
        // Giving up on confirming it's them isn't a failure: the form stays as it was.
        if (!(caught instanceof ReauthCancelled)) throw caught
      }
    },
  })
  const origin = typeof window === "undefined" ? "" : window.location.origin
  const commands = cliBuildCommands(origin, resourceId)
  return (
    <>
      <TaskDialog
        open
        onOpenChange={(open) => (open ? undefined : onClose())}
        title={created ? "Token created" : "Build from the command line"}
        description={
          created
            ? undefined
            : `The kubeify build command uploads a folder from your computer and builds it on your build servers. This token can only build and deploy ${resourceName} and read its build logs, and never gives more access than you have.`
        }
        submitLabel="Create token"
        footer={created ? <DialogDone /> : undefined}
        onSubmit={() => submitDialog(form, { keepOpen: true })}
      >
        {created ? (
          <>
            <Notice tone="warning" title="Copy it now. You won’t see it again." />
            <Copyable value={created.token} label="token" variant="block" />
            <FormField label="On your computer">
              <Copyable variant="block" label="commands" value={commands.local} />
            </FormField>
            <FormField label="In GitHub Actions" description="Save the token as a repository secret named KUBEIFY_TOKEN.">
              <Copyable variant="block" label="workflow step" value={commands.workflow} />
            </FormField>
          </>
        ) : (
          <form.AppField name="expires_in_days">
            {(field) => (
              <field.Select
                label="Expires after"
                fallback="90"
                options={[
                  { value: "30", label: "30 days" },
                  { value: "90", label: "90 days" },
                  { value: "365", label: "1 year" },
                ]}
              />
            )}
          </form.AppField>
        )}
      </TaskDialog>
      {reauth.dialog}
    </>
  )
}
