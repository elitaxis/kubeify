import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useState } from "react"
import { saveForm, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { HOME_ROUTE } from "@/components/shell/nav-items"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import type { Org } from "@/lib/api/types"
import { isReason } from "@/lib/api/messages"
import { invalidate } from "@/lib/data"
import { plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import styles from "@/features/shared/screens.module.css"
import { LeaveAtCloudflareConfirm, leftBehindFrom, type LeftBehind } from "@/features/cloudflare/leave-confirm"
import { linkTo } from "@/lib/links"
import { SettingsBody } from "./settings-body"

export function OrgGeneralScreen() {
  const { org } = useWorkspace()
  return (
    <>
      <PageHeader title="Organization" trail={[{ label: "Settings", link: linkTo({ to: "/settings" }) }]} />
      <SettingsBody>{!org ? <SkeletonLines lines={4} label="Loading organization…" /> : <KeepDraft version={org.updated_at}><OrgSettings org={org} /></KeepDraft>}</SettingsBody>
    </>
  )
}

function OrgSettings({ org }: { org: Org }) {
  const navigate = useNavigate()
  const { permissions, projects, instanceAdmin } = useWorkspace()
  const form = useAppForm({
    defaultValues: { name: org.name, slug: org.slug },
    onSubmit: async ({ value }) => {
      await api.patch(`/orgs/${org.id}`, { name: value.name.trim(), slug: value.slug.trim() })
      void invalidate("/orgs")
    },
  })
  const { name, slug } = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  // What Kubeify still keeps at Cloudflare for the org (one list: DNS records, rules, certificates, customer domains
  // whose removal can no longer succeed): deleting anyway leaves it there. `billed`: stuck customer domains among it.
  const [leftBehind, setLeftBehind] = useState<LeftBehind | null>(null)
  const deleted = async () => {
    notify.success(`Deleted ${org.name}`)
    await invalidate("/orgs")
    navigate({ to: HOME_ROUTE, replace: true })
  }

  const canManage = permissions.can("org:manage")
  const canDelete = permissions.can("org:delete")
  const dirty = name !== org.name || slug !== org.slug

  // Sign-in group mappings grant roles in the default org, so it needs a successor first. Whether this is the
  // instance's last org isn't knowable from the orgs this person belongs to: the server refuses that (`only_org`).
  const deleteBlocked = org.is_default
    ? instanceAdmin
      ? "This is the default organization. Make another organization the default first, under Settings → Organizations."
      : "This is the default organization. Ask a Kubeify admin to make another organization the default first."
    : projects.length > 0
      ? `Delete its ${plural(projects.length, "project")} first.`
      : undefined

  return (
          <div>
            <Section id="org-details" title="Name and short name" description={canManage ? "The short name is used in web addresses and commands." : "Only organization admins can change these."} layout="aside">
              <form className={styles.form} onSubmit={saveForm(form)}>
                <form.AppField name="name">{(field) => <field.Text label="Name" name="org-name" required disabled={!canManage} />}</form.AppField>
                <form.AppField name="slug">
                  {(field) => <field.Text label="Short name" name="org-slug" mono spellCheck={false} autoCapitalize="off" required disabled={!canManage} />}
                </form.AppField>
                <SaveBar canEdit={canManage} dirty={dirty} pending={saving} primary />
              </form>
            </Section>
            {canDelete ? (
              <Section id="delete-org" title="Delete organization" description="Removes its members, roles, invites and settings for good." layout="aside">
                <div>
                  <DestructiveConfirm
                    resourceName={org.slug}
                    resourceKind="organization"
                    actionLabel="Delete organization"
                    disabledReason={deleteBlocked}
                    consequences={["Every member loses access to it right away.", "Its roles, invites and settings are deleted.", "This can’t be undone."]}
                    onConfirm={async () => {
                      try {
                        await api.delete(`/orgs/${org.id}`, { confirm: org.slug })
                      } catch (caught) {
                        // Customer domains still being removed (`customer_domains_remain`) are never left: shown as is.
                        if (!isReason(caught, "cloudflare_cleanup", "cloudflare_cleanup_stuck")) throw caught
                        setLeftBehind(leftBehindFrom(caught, "cloudflare_cleanup_stuck"))
                        return
                      }
                      await deleted()
                    }}
                  />
                  {leftBehind ? (
                    <LeaveAtCloudflareConfirm
                      left={leftBehind}
                      title={
                        <>
                          Delete <span translate="no">{org.name}</span> anyway?
                        </>
                      }
                      description="These are still at Cloudflare for this organization. Deleting it also removes its Cloudflare connections and their tokens, so nothing can clean them up later:"
                      resourceName={org.slug}
                      resourceKind="organization"
                      actionLabel="Delete anyway"
                      onClose={() => setLeftBehind(null)}
                      onConfirm={async () => {
                        await api.delete(`/orgs/${org.id}`, { confirm: org.slug, leave_at_cloudflare: true })
                        setLeftBehind(null)
                        await deleted()
                      }}
                    />
                  ) : null}
                </div>
              </Section>
            ) : null}
          </div>
  )
}
