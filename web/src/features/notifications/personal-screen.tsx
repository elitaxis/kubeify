"use client"

import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import type { Route } from "next"
import { useState } from "react"
import { CheckboxField, FormField, SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { startSave } from "@/components/ui/save-result"
import { AccountBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { CatalogueView, NotificationSeverity, PersonalNotificationSettings } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import { useWorkspace } from "@/lib/workspace"
import { EventPicker } from "./event-picker"
import { CATALOG_KEY, compress, expand, severityOptions } from "./model"
import { DeliveryLog } from "./org-screen"
import styles from "./notifications.module.css"

const KEY = "/me/notifications"

export function PersonalNotificationsScreen() {
  const settings = useApi<PersonalNotificationSettings>(KEY)
  const catalogue = useApi<CatalogueView>(CATALOG_KEY)
  return (
    <>
      <PageHeader title="Notifications" trail={[{ label: "Account", href: "/account" as Route }]} />
      <AccountBody>
        {settings.error && !settings.data ? (
          <LoadError error={settings.error} onRetry={() => settings.reload()} what="your notification settings" />
        ) : !settings.data || !catalogue.data ? (
          <SkeletonLines lines={8} label="Loading your notification settings…" />
        ) : (
          <>
            <KeepDraft version={JSON.stringify(settings.data)}><PersonalForm data={settings.data} catalogue={catalogue.data} /></KeepDraft>
            <Section id="security-alerts" title="Security alerts" layout="aside" description="About your own account.">
              <p className={styles.summary}>New sign-ins, two-factor changes, new API tokens and repeated failed sign-ins are always emailed to you.</p>
            </Section>
            <DeliveryLog path="/me/notification-deliveries" title="Emails sent to you" showChannel={false} />
          </>
        )}
      </AccountBody>
    </>
  )
}

function PersonalForm({ data, catalogue }: { data: PersonalNotificationSettings; catalogue: CatalogueView }) {
  const { projects } = useWorkspace()
  const personal = catalogue.kinds.filter((k) => k.personal)
  const [kinds, setKinds] = useState<Set<string>>(() => expand(data.email_events, catalogue))
  const [severity, setSeverity] = useState<NotificationSeverity>(data.min_severity)
  const [muted, setMuted] = useState<Set<string>>(() => new Set(data.muted_projects))
  const [pending, setPending] = useState(false)
  const events = compress(kinds, catalogue, personal).filter((s) => !s.startsWith("security."))
  const dirty =
    JSON.stringify(events) !== JSON.stringify(compress(expand(data.email_events, catalogue), catalogue, personal).filter((s) => !s.startsWith("security."))) ||
    severity !== data.min_severity ||
    JSON.stringify([...muted].sort()) !== JSON.stringify([...data.muted_projects].sort())

  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault()
        const attempt = startSave(event)
        setPending(true)
        try {
          const next = await api.put<PersonalNotificationSettings>(KEY, { email_events: events, min_severity: severity, muted_projects: [...muted] })
          setCached(KEY, next)
          attempt.saved()
        } catch (caught) {
          attempt.failed(errorMessage(caught))
        } finally {
          setPending(false)
        }
      }}
    >
      <Section id="email" title="Email" layout="aside" description={<>Sent to {data.email}. Only about things you can see.</>}>
        <div className={styles.form}>
          {!data.mail_configured ? (
            <Notice tone="warning" title="Email isn’t set up on this Kubeify">
              Nothing is sent until a Kubeify admin sets up email.
            </Notice>
          ) : null}
          {data.defaults ? <p className={styles.note}>You haven’t changed these yet. By default you get an email for approvals you can decide and for channels that were turned off.</p> : null}
          <EventPicker catalogue={catalogue} value={kinds} onChange={setKinds} available={personal} label="Email me about" />
          <FormField label="Minimum severity" description="Less serious events are left out.">
            <SelectInput name="personal-severity" options={severityOptions} value={severity} onValueChange={(value) => setSeverity((value ?? "info") as NotificationSeverity)} />
          </FormField>
        </div>
      </Section>
      <Section id="muted" title="Muted projects" layout="aside" description="Nothing about these projects is emailed to you.">
        {projects.length === 0 ? (
          <p className={styles.summary}>No projects yet.</p>
        ) : (
          <div className={styles.projects}>
            {projects.map((p) => (
              <CheckboxField
                key={p.id}
                label={p.name}
                checked={muted.has(p.id)}
                onCheckedChange={(checked) => {
                  const next = new Set(muted)
                  if (checked) next.add(p.id)
                  else next.delete(p.id)
                  setMuted(next)
                }}
              />
            ))}
          </div>
        )}
      </Section>
      <SaveBar dirty={dirty} pending={pending} primary saveLabel="Save notification settings" />
    </form>
  )
}
