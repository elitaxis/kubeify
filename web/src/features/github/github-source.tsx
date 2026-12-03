"use client"

import { RefreshCw } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { ComboInput } from "@/components/ui/combobox"
import { FormField, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { GithubApp, GithubInstallation, GithubRepositoryView, ItemList } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import styles from "./github.module.css"

export interface GithubSourceValue {
  installationId: string
  repository: string
  ref: string
  autoDeploy: boolean
}

// App installation → repository → branch, for a resource built from GitHub.
export function GithubRepositoryPicker({ value, onChange, errorAt }: { value: GithubSourceValue; onChange: (patch: Partial<GithubSourceValue>) => void; errorAt: (field: string) => string | undefined }) {
  const { org } = useWorkspace()
  const perms = usePermissions({ orgId: org?.id })
  const installations = useApi<ItemList<GithubInstallation>>(org ? `/orgs/${org.id}/github/installations` : null)
  const apps = useApi<ItemList<GithubApp>>(org ? `/orgs/${org.id}/github/apps` : null)
  const reposKey = value.installationId ? `/github/installations/${value.installationId}/repositories` : null
  const repos = useApi<ItemList<GithubRepositoryView>>(reposKey)
  const [syncing, setSyncing] = useState(false)
  const items = installations.data?.items ?? []
  const multipleApps = (apps.data?.items.length ?? 0) > 1

  if (installations.data && items.length === 0) {
    return (
      <Notice
        title="No GitHub installations yet."
        action={
          <Link href={"/settings/integrations/github" as Route} className="link">
            GitHub settings
          </Link>
        }
      >
        {perms.can("provider:manage") ? "Connect GitHub and install the app on your repositories first." : "Ask an owner or admin to connect GitHub and install the app."}
      </Notice>
    )
  }

  const installationOptions = items.map((item) => {
    const app = apps.data?.items.find((entry) => entry.id === item.app_id)
    return {
      value: item.id,
      label: `${item.account_login}${multipleApps && app ? ` · ${app.name}` : ""}${item.suspended ? " (suspended)" : ""}`,
      disabled: item.suspended,
    }
  })
  const repoOptions = (repos.data?.items ?? [])
    .filter((repo) => !repo.archived)
    .map((repo) => ({ value: repo.full_name, label: repo.full_name, hint: `${repo.private ? "Private" : "Public"} · ${repo.default_branch}` }))

  return (
    <div className={styles.picker}>
      <FormField label="GitHub account" error={errorAt("installation_id")}>
        <SelectInput
          options={installationOptions}
          value={value.installationId || null}
          onValueChange={(next) => onChange({ installationId: next ?? "", repository: "" })}
          placeholder={installations.data ? "Choose an installation…" : "Loading…"}
        />
      </FormField>
      <div className={styles.pickerRow}>
        <FormField label="Repository" error={errorAt("repository")} description={repos.data && repoOptions.length === 0 ? "No repositories cached. Refresh to ask GitHub." : undefined}>
          <ComboInput
            mono
            options={repoOptions}
            value={value.repository || null}
            onValueChange={(next) => {
              const repo = repos.data?.items.find((item) => item.full_name === next)
              onChange({ repository: next ?? "", ...(repo ? { ref: repo.default_branch } : {}) })
            }}
            placeholder={value.installationId ? "owner/name" : "Choose an account first"}
            disabled={!value.installationId}
            empty="No matching repositories."
          />
        </FormField>
        {perms.can("provider:manage") ? (
          <div>
            <Button
              disabled={!value.installationId || syncing}
              aria-busy={syncing || undefined}
              onClick={async () => {
                setSyncing(true)
                try {
                  await api.post(`/github/installations/${value.installationId}/repositories/sync`)
                  await invalidate(reposKey ?? "")
                } catch (caught) {
                  notify.error("Couldn’t refresh from GitHub", { description: errorMessage(caught) })
                } finally {
                  setSyncing(false)
                }
              }}
            >
              <RefreshCw aria-hidden="true" />
              Refresh
            </Button>
          </div>
        ) : null}
      </div>
      <FormField label="Branch" description="Pushes to this branch deploy when automatic deploys are on." error={errorAt("ref")}>
        <TextInput mono value={value.ref} onValueChange={(next: string) => onChange({ ref: next })} spellCheck={false} autoCapitalize="off" name="github-ref" />
      </FormField>
      <SwitchField
        label="Deploy on every push"
        description="Commits with [skip deploy] or [skip ci] in the message are not deployed."
        checked={value.autoDeploy}
        onCheckedChange={(checked: boolean) => onChange({ autoDeploy: checked })}
      />
    </div>
  )
}
