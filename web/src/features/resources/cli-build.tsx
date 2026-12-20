"use client"

import { useState } from "react"
import { Copyable } from "@/components/ui/copyable"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { FormField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { ReauthCancelled, useReauth } from "@/features/account/reauth"
import { api } from "@/lib/api"
import type { CreatedToken } from "@/lib/api/types"
import { CLI_BUILD_PERMISSIONS, cliBuildCommands } from "./cli-build-model"

// A token that can only build and deploy this resource, for CI.
export function CliBuildTokenDialog({ resourceId, resourceName, onClose }: { resourceId: string; resourceName: string; onClose: () => void }) {
  const reauth = useReauth()
  const [days, setDays] = useState<string | null>("90")
  const [created, setCreated] = useState<CreatedToken | null>(null)
  const origin = typeof window === "undefined" ? "" : window.location.origin
  const commands = cliBuildCommands(origin, resourceId)
  return (
    <>
      <TaskDialog
        open
        onOpenChange={(open) => (open ? undefined : onClose())}
        title={created ? "Token created" : "Build from your machine or CI"}
        description={
          created
            ? undefined
            : `kubeify build uploads a local directory and builds it on your build servers. This token can only build and deploy ${resourceName} and read its build logs, never more than you hold.`
        }
        submitLabel="Create token"
        footer={created ? <DialogDone /> : undefined}
        onSubmit={async () => {
          try {
            const result = await reauth.run((proof) =>
              api.post<CreatedToken>("/me/tokens", {
                name: `${resourceName} kubeify build`,
                permissions: CLI_BUILD_PERMISSIONS,
                resource_id: resourceId,
                expires_in_days: Number(days ?? "90"),
                ...proof,
              }),
            )
            setCreated(result)
            return false
          } catch (caught) {
            if (caught instanceof ReauthCancelled) return false
            throw caught
          }
        }}
      >
        {created ? (
          <>
            <Notice tone="warning" title="Copy it now. You won’t see it again." />
            <Copyable value={created.token} label="token" variant="block" />
            <FormField label="On your machine">
              <Copyable variant="block" label="commands" value={commands.local} />
            </FormField>
            <FormField label="In GitHub Actions" description="Store the token as the repository secret KUBEIFY_TOKEN.">
              <Copyable variant="block" label="workflow step" value={commands.workflow} />
            </FormField>
          </>
        ) : (
          <FormField label="Expires after">
            <SelectInput
              value={days}
              onValueChange={setDays}
              options={[
                { value: "30", label: "30 days" },
                { value: "90", label: "90 days" },
                { value: "365", label: "1 year" },
              ]}
            />
          </FormField>
        )}
      </TaskDialog>
      {reauth.dialog}
    </>
  )
}
