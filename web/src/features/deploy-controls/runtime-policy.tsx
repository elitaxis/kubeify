"use client"

import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { SwitchField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { PolicyOverrides, ProjectDetail, ProjectPolicy, RuntimePolicy } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { usePermissions, useWorkspace } from "@/lib/workspace"
import { policyRules } from "./model"
import { QuotaSection } from "./quota"
import styles from "./controls.module.css"

export function OrgRuntimePolicyScreen() {
  const { org } = useWorkspace()
  const perms = usePermissions({ orgId: org?.id })
  const path = `/orgs/${org?.id}/runtime-policy`
  const policy = useApi<RuntimePolicy>(org ? path : null)
  return (
    <>
      <PageHeader title="Runtime policy" trail={[{ label: "Settings", href: "/settings" as Route }]} />
      <SettingsBody>
        <Section
          id="runtime-policy"
          title="Defaults for every project"
          layout="aside"
          description="Checked before any workload starts; a deploy that breaks a rule is refused and names it. Projects can be stricter; only people who can change these settings can loosen a rule for one project."
        >
          {policy.error && !policy.data ? (
            <LoadError error={policy.error} onRetry={() => policy.reload()} what="the runtime policy" />
          ) : !policy.data || perms.loading ? (
            <SkeletonLines lines={6} label="Loading the runtime policy…" />
          ) : (
            <OrgPolicyForm key={JSON.stringify(policy.data)} data={policy.data} path={path} canEdit={perms.can("settings:manage")} />
          )}
        </Section>
      </SettingsBody>
    </>
  )
}

function OrgPolicyForm({ data, path, canEdit }: { data: RuntimePolicy; path: string; canEdit: boolean }) {
  const [draft, setDraft] = useState<RuntimePolicy>(data)
  const [pending, setPending] = useState(false)
  const dirty = JSON.stringify(draft) !== JSON.stringify(data)
  return (
    <form
      className={styles.form}
      aria-label="Organization runtime policy"
      onSubmit={async (event) => {
        event.preventDefault()
        setPending(true)
        try {
          await api.put(path, draft)
          notify.success("Runtime policy saved", { description: "It applies from the next deploy." })
          await invalidate(path, (key) => key.endsWith("/runtime-policy"))
        } catch (caught) {
          notify.error("Couldn’t save the runtime policy", { description: errorMessage(caught) })
        } finally {
          setPending(false)
        }
      }}
    >
      {!canEdit ? <p className={styles.note}>Ask an admin to change it.</p> : null}
      <p className={styles.note}>
        Privileged containers, the host network, host paths and runtime sockets give root on the machine, so turning those rules off takes effect only on servers and clusters an instance admin made exclusive to this organization (Exclusive use, in the server’s settings). On shared ones they always apply. Paths under /proc, /sys and /dev are never mounted.
      </p>
      <ul className={styles.policyList} aria-label="Rules">
        {policyRules.map((rule) => (
          <li key={rule.key} className={styles.policyRow}>
            <SwitchField label={rule.label} description={rule.help} checked={draft[rule.key]} onCheckedChange={(checked: boolean) => setDraft((current) => ({ ...current, [rule.key]: checked }))} disabled={!canEdit} />
          </li>
        ))}
      </ul>
      {canEdit ? (
        <div className={styles.actions}>
          <Button type="submit" variant="primary" disabled={!dirty || pending} aria-busy={pending || undefined}>
            Save runtime policy
          </Button>
        </div>
      ) : null}
    </form>
  )
}

export function ProjectPolicyScreen({ projectId }: { projectId: string }) {
  const detail = useApi<ProjectDetail>(`/projects/${projectId}`)
  const project = detail.data?.project
  const perms = usePermissions({ orgId: project?.org_id, projectId })
  const orgPerms = usePermissions({ orgId: project?.org_id })
  const trail = [{ label: "Projects", href: "/projects" as Route }, ...(project ? [{ label: project.name, href: `/projects/${project.id}` as Route }] : [])]
  if (detail.error && !detail.data) {
    const missing = detail.error instanceof ApiError && detail.error.status === 404
    return (
      <>
        <PageHeader title="Runtime policy and quota" trail={trail} />
        {missing ? <Notice title="This project doesn’t exist, or you don’t have access to it." /> : <LoadError error={detail.error} onRetry={() => detail.reload()} what="the project" />}
      </>
    )
  }
  return (
    <>
      <PageHeader title="Runtime policy and quota" trail={trail} description={project ? `Rules and limits for every environment of ${project.name}.` : undefined} />
      {!project || perms.loading ? (
        <SkeletonLines lines={8} label="Loading…" />
      ) : (
        <>
          <ProjectPolicySection projectId={project.id} canEdit={perms.can("settings:manage")} canLoosen={orgPerms.can("settings:manage")} />
          <QuotaSection path={`/projects/${project.id}/quota`} scopeLabel="project" canEdit={perms.can("settings:manage")} />
        </>
      )}
    </>
  )
}

function ProjectPolicySection({ projectId, canEdit, canLoosen }: { projectId: string; canEdit: boolean; canLoosen: boolean }) {
  const path = `/projects/${projectId}/runtime-policy`
  const policy = useApi<ProjectPolicy>(path)
  return (
    <Section
      id="runtime-policy"
      title="Runtime policy"
      layout="aside"
      description={
        <>
          Starts from the{" "}
          <Link href={"/settings/runtime-policy" as Route} className="link">
            organization’s defaults
          </Link>
          . This project can be stricter; loosening a rule the organization blocks needs an organization admin.
        </>
      }
    >
      {policy.error && !policy.data ? (
        <LoadError error={policy.error} onRetry={() => policy.reload()} what="the runtime policy" />
      ) : !policy.data ? (
        <SkeletonLines lines={6} label="Loading the runtime policy…" />
      ) : (
        <ProjectPolicyForm key={JSON.stringify(policy.data.overrides)} data={policy.data} path={path} canEdit={canEdit} canLoosen={canLoosen} />
      )}
    </Section>
  )
}

function ProjectPolicyForm({ data, path, canEdit, canLoosen }: { data: ProjectPolicy; path: string; canEdit: boolean; canLoosen: boolean }) {
  const [overrides, setOverrides] = useState<PolicyOverrides>(data.overrides)
  const [pending, setPending] = useState(false)
  const dirty = policyRules.some((rule) => (overrides[rule.key] ?? null) !== (data.overrides[rule.key] ?? null))

  return (
    <form
      className={styles.form}
      aria-label="Project runtime policy"
      onSubmit={async (event) => {
        event.preventDefault()
        setPending(true)
        try {
          const body = Object.fromEntries(policyRules.map((rule) => [rule.key, overrides[rule.key] ?? null]))
          await api.put(path, body)
          notify.success("Runtime policy saved", { description: "It applies from the next deploy." })
          await invalidate(path)
        } catch (caught) {
          notify.error("Couldn’t save the runtime policy", { description: errorMessage(caught) })
        } finally {
          setPending(false)
        }
      }}
    >
      {!canEdit ? <p className={styles.note}>Ask an admin to change it.</p> : null}
      <ul className={styles.policyList} aria-label="Rules">
        {policyRules.map((rule) => {
          const orgValue = data.org[rule.key]
          const override = overrides[rule.key] ?? null
          const effective = override ?? orgValue
          const loosens = orgValue && override === false
          const wasLoosened = data.loosened.includes(rule.key)
          // Turning off a rule the organization blocks loosens it: organization admins only.
          const lockedOn = effective && orgValue && !canLoosen
          const disabled = !canEdit || Boolean(lockedOn)
          return (
            <li key={rule.key} className={styles.policyRow}>
              <div>
                <SwitchField
                  label={rule.label}
                  description={
                    <>
                      {rule.help}
                      <span className={styles.policyMeta}>
                        <span>Organization: {orgValue ? "on" : "off"}</span>
                        <span>{override === null ? "Inherited" : override === orgValue ? "Set here (same as organization)" : override ? "Stricter here" : "Loosened here"}</span>
                        {loosens || wasLoosened ? <span className={styles.loosened}>Loosened: only organization admins can keep or change this.</span> : null}
                        {lockedOn && canEdit && !loosens ? <span>Turning it off needs an organization admin.</span> : null}
                      </span>
                    </>
                  }
                  checked={effective}
                  onCheckedChange={(checked: boolean) => setOverrides((current) => ({ ...current, [rule.key]: checked === orgValue ? null : checked }))}
                  disabled={disabled}
                />
              </div>
              {canEdit && override !== null && (!wasLoosened || canLoosen) ? (
                <Button size="sm" variant="ghost" onClick={() => setOverrides((current) => ({ ...current, [rule.key]: null }))} aria-label={`Reset ${rule.label} to the organization’s setting`}>
                  Reset
                </Button>
              ) : null}
            </li>
          )
        })}
      </ul>
      {canEdit ? (
        <div className={styles.actions}>
          <Button type="submit" variant="primary" disabled={!dirty || pending} aria-busy={pending || undefined}>
            Save runtime policy
          </Button>
        </div>
      ) : null}
    </form>
  )
}
