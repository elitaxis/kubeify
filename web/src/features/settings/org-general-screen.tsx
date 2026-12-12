"use client"

import { useRouter } from "next/navigation"
import { useState } from "react"
import { HOME_ROUTE } from "@/components/shell/nav-items"
import { Button } from "@/components/ui/button"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { FormField, TextInput } from "@/components/ui/forms"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import type { Org } from "@/lib/api/types"
import { errorMessage, fieldErrors, isReason } from "@/lib/api/messages"
import { invalidate } from "@/lib/data"
import { plural } from "@/lib/format"
import { useWorkspace } from "@/lib/workspace"
import styles from "@/features/shared/screens.module.css"
import { SettingsBody } from "./settings-body"

export function OrgGeneralScreen() {
  const { org } = useWorkspace()
  return (
    <>
      <PageHeader title="Organization" trail={[{ label: "Settings", href: "/settings" }]} />
      <SettingsBody>{!org ? <SkeletonLines lines={4} label="Loading organization…" /> : <OrgSettings key={org.updated_at} org={org} />}</SettingsBody>
    </>
  )
}

function OrgSettings({ org }: { org: Org }) {
  const router = useRouter()
  const { permissions, projects, instanceAdmin } = useWorkspace()
  const [name, setName] = useState(org.name)
  const [slug, setSlug] = useState(org.slug)
  const [errors, setErrors] = useState<Record<string, string>>({})
  // What Kubeify still keeps at Cloudflare for the org (one list: DNS records, rules, certificates, customer domains
  // whose removal can no longer succeed): deleting anyway leaves it there. `billed`: stuck customer domains among it.
  const [leftBehind, setLeftBehind] = useState<{ message: string; billed: boolean } | null>(null)
  const deleted = async () => {
    notify.success(`Deleted ${org.name}`)
    await invalidate("/orgs")
    router.replace(HOME_ROUTE)
  }

  const canManage = permissions.can("org:manage")
  const canDelete = permissions.can("org:delete")
  const dirty = name !== org.name || slug !== org.slug

  // Sign-in group mappings grant roles in the default org, so it needs a successor first. Whether this is the
  // instance's last org isn't knowable from the orgs this person belongs to: the server refuses that (`only_org`).
  const deleteBlocked = org.is_default
    ? instanceAdmin
      ? "This is the default organization. Make another organization the default first, under Settings → Organizations."
      : "This is the default organization. Ask an instance admin to make another organization the default first."
    : projects.length > 0
      ? `Delete its ${plural(projects.length, "project")} first.`
      : undefined

  return (
          <div>
            <Section id="org-details" title="Organization" description={canManage ? "Its name and the slug used in URLs and the API." : "Only org admins can change these."} layout="aside">
              <form
                className={styles.form}
                onSubmit={async (event) => {
                  event.preventDefault()
                  setErrors({})
                  try {
                    await api.patch(`/orgs/${org.id}`, { name: name.trim(), slug: slug.trim() })
                    notify.success("Organization saved")
                    await invalidate("/orgs")
                  } catch (caught) {
                    const byField = fieldErrors(caught)
                    setErrors(byField)
                    if (Object.keys(byField).length === 0) notify.error("Couldn’t save", { description: errorMessage(caught) })
                  }
                }}
              >
                <FormField label="Name" error={errors.name} disabled={!canManage}>
                  <TextInput name="org-name" required value={name} onValueChange={(value: string) => setName(value)} disabled={!canManage} />
                </FormField>
                <FormField label="Slug" error={errors.slug} disabled={!canManage}>
                  <TextInput name="org-slug" mono spellCheck={false} autoCapitalize="off" required value={slug} onValueChange={(value: string) => setSlug(value)} disabled={!canManage} />
                </FormField>
                {canManage ? (
                  <div className={styles.formActions}>
                    <Button type="submit" variant="primary" disabled={!dirty}>
                      Save
                    </Button>
                  </div>
                ) : null}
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
                    consequences={["Every member loses access to it right away.", "Its roles, invites and settings are deleted.", "This can’t be restored."]}
                    onConfirm={async () => {
                      try {
                        await api.delete(`/orgs/${org.id}`, { confirm: org.slug })
                      } catch (caught) {
                        // Customer domains still being removed (`customer_domains_remain`) are never left: shown as is.
                        if (!isReason(caught, "cloudflare_cleanup", "cloudflare_cleanup_stuck")) throw caught
                        setLeftBehind({ message: errorMessage(caught), billed: isReason(caught, "cloudflare_cleanup_stuck") })
                        return
                      }
                      await deleted()
                    }}
                  />
                  {leftBehind ? (
                    <DestructiveConfirm
                      trigger={false}
                      open
                      onOpenChange={(open) => !open && setLeftBehind(null)}
                      resourceName={org.slug}
                      resourceKind="organization"
                      actionLabel="Delete anyway"
                      description="Kubeify still keeps things at Cloudflare for this organization. Its connections and their tokens go with it, so nothing can clean them up later:"
                      consequences={[
                        leftBehind.message,
                        "They stay there as they are (listed with their Cloudflare IDs in the audit log); remove them in Cloudflare’s dashboard when you no longer need them.",
                        ...(leftBehind.billed
                          ? ["Customer domains left there keep being billed by Cloudflare and keep sending their visitors to your servers until removed."]
                          : []),
                      ]}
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
