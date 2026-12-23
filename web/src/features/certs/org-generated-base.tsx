"use client"

import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { useRef, useState } from "react"
import { FormField, TextInput } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { startSave } from "@/components/ui/save-result"
import { DnsRecord } from "@/features/instance/dns-record"
import { LoadError } from "@/features/shared/load-error"
import { PublishConfirm, publishesNow } from "@/features/shared/would-publish"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { OrgRoutingSettings, WouldPublish } from "@/lib/api/types"
import { invalidate, setCached, useApi } from "@/lib/data"
import styles from "./certs.module.css"

// The organization's own domain for generated addresses (`/orgs/{id}/routing`). Without one, Kubeify's domain
// or sslip.io addresses apply. Setting it also names, within seconds, this organization's apps already waiting for
// one (environments that publish every app, pull request previews; decision n56): the API counts them, the copy says
// how many and saving asks first when it isn't none. Org admins (`settings:manage`) change it; others read it.
export function OrgGeneratedBase({ orgId, canEdit }: { orgId: string; canEdit: boolean }) {
  const key = `/orgs/${orgId}/routing`
  const routing = useApi<OrgRoutingSettings>(key)
  const now = routing.data?.preview_base_domain ? null : publishesNow(routing.data?.would_publish)
  return (
    <Section
      id="generated-domains"
      title="Generated addresses"
      description={`Your own domain for the addresses Kubeify generates for this organization’s apps.${now ? ` Setting it ${now}.` : ""}`}
    >
      {routing.error ? (
        <LoadError error={routing.error} onRetry={() => routing.reload()} what="the generated address settings" />
      ) : routing.data ? (
        <KeepDraft version={routing.data.preview_base_domain ?? ""}><BaseForm path={key} current={routing.data.preview_base_domain ?? ""} waiting={routing.data.would_publish ?? undefined} canEdit={canEdit} /></KeepDraft>
      ) : null}
    </Section>
  )
}

function BaseForm({ path, current, waiting, canEdit }: { path: string; current: string; waiting?: WouldPublish; canEdit: boolean }) {
  const [saving, setSaving] = useState(false)
  const [base, setBase] = useState(current)
  const [error, setError] = useState<string | undefined>()
  const [confirming, setConfirming] = useState(false)
  const next = base.trim().toLowerCase()
  const changed = next !== current
  // Only a first base publishes what waits: with one already set, those apps have their names.
  const publishing = next && !current && waiting?.resources ? waiting : undefined
  // Read when the save starts, from Save or from the confirmation.
  const form = useRef<HTMLFormElement>(null)
  const submit = async () => {
    const attempt = startSave(form.current)
    setError(undefined)
    try {
      const routing = await api.put<OrgRoutingSettings>(path, { preview_base_domain: base.trim() || null })
      setCached(path, routing)
      attempt.saved(publishing ? `Publishing ${publishing.resources === 1 ? "1 app" : `${publishing.resources} apps`} that waited for an address.` : "Addresses already given out stay the same.")
      await invalidate(path)
    } catch (caught) {
      const byField = fieldErrors(caught)
      const conflict = caught instanceof ApiError && caught.status === 409 ? errorMessage(caught) : undefined
      setError(byField.preview_base_domain ?? conflict)
      attempt.failed(errorMessage(caught), byField.preview_base_domain ?? conflict)
    }
  }
  return (
    <form
      ref={form}
      className={styles.form}
      onSubmit={async (event) => {
        event.preventDefault()
        if (!canEdit) return
        if (publishing) setConfirming(true)
        else {
          setSaving(true)
          await submit().finally(() => setSaving(false))
        }
      }}
    >
      <FormField
        label="Domain for generated addresses"
        error={error}
        description={
          canEdit
            ? "Apps get addresses under it: apps.example.com gives web-production-shop.apps.example.com. Leave empty to use Kubeify’s."
            : "An organization admin changes it."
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
      {next ? <DnsRecord type="A or AAAA" name={`*.${next}`} value={<span>The IP addresses of your servers</span>} /> : null}
      <SaveBar canEdit={canEdit} dirty={changed} pending={saving} primary saveLabel="Save domain" />
      {publishing ? <PublishConfirm value={publishing} open={confirming} onOpenChange={setConfirming} confirmLabel="Save and publish" onConfirm={submit} /> : null}
    </form>
  )
}
