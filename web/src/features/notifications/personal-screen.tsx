import { useSelector } from "@tanstack/react-form"
import { useState } from "react"
import { saveForm, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { CheckboxField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { AccountBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import type { CatalogueView, PersonalNotificationSettings } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import { useWorkspace } from "@/lib/workspace"
import { linkTo } from "@/lib/links"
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
      <PageHeader title="Notifications" trail={[{ label: "Account", link: linkTo({ to: "/account" }) }]} />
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
  const own = (kinds: ReadonlySet<string>) => compress(new Set(kinds), catalogue, personal).filter((s) => !s.startsWith("security."))
  const [defaultValues] = useState(() => ({ email_events: expand(data.email_events, catalogue), min_severity: data.min_severity, muted_projects: new Set(data.muted_projects) }))
  const form = useAppForm({
    defaultValues,
    onSubmit: async ({ value }) => {
      const next = await api.put<PersonalNotificationSettings>(KEY, { email_events: own(value.email_events), min_severity: value.min_severity, muted_projects: [...value.muted_projects] })
      setCached(KEY, next)
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const pending = useSelector(form.store, (state) => state.isSubmitting)
  const dirty =
    JSON.stringify(own(values.email_events)) !== JSON.stringify(own(expand(data.email_events, catalogue))) ||
    values.min_severity !== data.min_severity ||
    JSON.stringify([...values.muted_projects].sort()) !== JSON.stringify([...data.muted_projects].sort())

  return (
    // What can go wrong isn't about one field.
    <form onSubmit={saveForm(form, { errorsFor: () => ({}) })}>
      <Section id="email" title="Email" layout="aside" description={<>Sent to {data.email}. Only about things you can see.</>}>
        <div className={styles.form}>
          {!data.mail_configured ? (
            <Notice tone="warning" title="Email isn’t set up on this Kubeify">
              Nothing is sent until a Kubeify admin sets up email.
            </Notice>
          ) : null}
          {data.defaults ? <p className={styles.note}>You haven’t changed these yet. By default you get an email for approvals you can decide and for channels that were turned off.</p> : null}
          <form.AppField name="email_events">
            {(field) => <EventPicker catalogue={catalogue} value={field.state.value} onChange={(next) => field.handleChange(() => next)} available={personal} label="Email me about" />}
          </form.AppField>
          <form.AppField name="min_severity">
            {(field) => <field.Select label="Minimum severity" description="Less serious events are left out." name="personal-severity" options={severityOptions} fallback="info" />}
          </form.AppField>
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
                checked={values.muted_projects.has(p.id)}
                onCheckedChange={(checked) => {
                  const next = new Set(values.muted_projects)
                  if (checked) next.add(p.id)
                  else next.delete(p.id)
                  form.setFieldValue("muted_projects", () => next)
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
