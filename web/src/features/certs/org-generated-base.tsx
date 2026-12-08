"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { FormField, TextInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { PublishConfirm, publishesNow } from "@/features/shared/would-publish"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { OrgRoutingSettings, WouldPublish } from "@/lib/api/types"
import { invalidate, setCached, useApi } from "@/lib/data"
import styles from "./certs.module.css"

// The organization's own wildcard base for generated names (`/orgs/{id}/routing`). Without one, the instance's
// base or sslip.io names apply. Setting it also names, within seconds, this organization's apps already waiting for
// one (environments that publish every app, pull request previews; decision n56): the API counts them, the copy says
// how many and saving asks first when it isn't none. Org admins (`settings:manage`) change it; others read it.
export function OrgGeneratedBase({ orgId, canEdit }: { orgId: string; canEdit: boolean }) {
  const key = `/orgs/${orgId}/routing`
  const routing = useApi<OrgRoutingSettings>(key)
  const now = routing.data?.preview_base_domain ? null : publishesNow(routing.data?.would_publish)
  return (
    <Section
      id="generated-domains"
      title="Generated domains"
      description={`Where Generate domain names this organization’s apps.${now ? ` Setting it ${now}.` : ""}`}
    >
      {routing.error ? (
        <LoadError error={routing.error} onRetry={() => routing.reload()} what="generated domain settings" />
      ) : routing.data ? (
        <BaseForm key={routing.data.preview_base_domain ?? ""} path={key} current={routing.data.preview_base_domain ?? ""} waiting={routing.data.would_publish ?? undefined} canEdit={canEdit} />
      ) : null}
    </Section>
  )
}

function BaseForm({ path, current, waiting, canEdit }: { path: string; current: string; waiting?: WouldPublish; canEdit: boolean }) {
  const [base, setBase] = useState(current)
  const [error, setError] = useState<string | undefined>()
  const [confirming, setConfirming] = useState(false)
  const next = base.trim().toLowerCase()
  const changed = next !== current
  // Only a first base publishes what waits: with one already set, those apps have their names.
  const publishing = next && !current && waiting?.resources ? waiting : undefined
  const submit = async () => {
    setError(undefined)
    try {
      const saved = await api.put<OrgRoutingSettings>(path, { preview_base_domain: base.trim() || null })
      setCached(path, saved)
      notify.success(saved.preview_base_domain ? `Generated domains go under ${saved.preview_base_domain}` : "Generated domains use the instance’s base", {
        description: publishing ? `Publishing ${publishing.resources === 1 ? "1 app" : `${publishing.resources} apps`} that waited for a name.` : "Names already given out keep their host.",
      })
      await invalidate(path)
    } catch (caught) {
      const byField = fieldErrors(caught)
      const conflict = caught instanceof ApiError && caught.status === 409 ? errorMessage(caught) : undefined
      setError(byField.preview_base_domain ?? conflict)
      if (!byField.preview_base_domain && !conflict) notify.error("Couldn’t save", { description: errorMessage(caught) })
    }
  }
  return (
    <form
      className={styles.form}
      onSubmit={async (event) => {
        event.preventDefault()
        if (!canEdit) return
        if (publishing) setConfirming(true)
        else await submit()
      }}
    >
      <FormField
        label="Wildcard base"
        error={error}
        description={
          canEdit
            ? "Needs a *.base DNS record pointing at your servers, e.g. apps.example.com gives web-production-shop.apps.example.com. Empty: the instance’s."
            : "An owner or admin of this organization changes it."
        }
      >
        <TextInput
          mono
          value={base}
          onValueChange={(next: string) => setBase(next)}
          spellCheck={false}
          autoCapitalize="off"
          placeholder="apps.example.com"
          name="org-preview-base"
          disabled={!canEdit}
        />
      </FormField>
      {canEdit ? (
        <div className={styles.actions}>
          <Button type="submit" variant="primary" disabled={!changed}>
            Save base
          </Button>
        </div>
      ) : null}
      {publishing ? <PublishConfirm value={publishing} open={confirming} onOpenChange={setConfirming} confirmLabel="Save and publish" onConfirm={submit} /> : null}
    </form>
  )
}
