"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { FormField, TextInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { OrgRoutingSettings } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import styles from "./certs.module.css"

// The organization's own wildcard base for generated names (`/orgs/{id}/routing`). Without one, the instance's
// base or sslip.io names apply. Setting it publishes nothing: apps stay private until someone generates a domain
// or turns on an environment's switch (decision n56). Org admins (`settings:manage`) change it; others read it.
export function OrgGeneratedBase({ orgId, canEdit }: { orgId: string; canEdit: boolean }) {
  const key = `/orgs/${orgId}/routing`
  const routing = useApi<OrgRoutingSettings>(key)
  return (
    <Section
      id="generated-domains"
      title="Generated domains"
      description="Where Generate domain names this organization’s apps. Setting it publishes nothing."
    >
      {routing.error ? (
        <LoadError error={routing.error} onRetry={() => routing.reload()} what="generated domain settings" />
      ) : routing.data ? (
        <BaseForm key={routing.data.preview_base_domain ?? ""} path={key} current={routing.data.preview_base_domain ?? ""} canEdit={canEdit} />
      ) : null}
    </Section>
  )
}

function BaseForm({ path, current, canEdit }: { path: string; current: string; canEdit: boolean }) {
  const [base, setBase] = useState(current)
  const [error, setError] = useState<string | undefined>()
  const changed = base.trim().toLowerCase() !== current
  return (
    <form
      className={styles.form}
      onSubmit={async (event) => {
        event.preventDefault()
        if (!canEdit) return
        setError(undefined)
        try {
          const next = await api.put<OrgRoutingSettings>(path, { preview_base_domain: base.trim() || null })
          setCached(path, next)
          notify.success(next.preview_base_domain ? `Generated domains go under ${next.preview_base_domain}` : "Generated domains use the instance’s base", {
            description: "Names already given out keep their host.",
          })
        } catch (caught) {
          const byField = fieldErrors(caught)
          const conflict = caught instanceof ApiError && caught.status === 409 ? errorMessage(caught) : undefined
          setError(byField.preview_base_domain ?? conflict)
          if (!byField.preview_base_domain && !conflict) notify.error("Couldn’t save", { description: errorMessage(caught) })
        }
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
    </form>
  )
}
