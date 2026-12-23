"use client"

import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { SwitchField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { startSave } from "@/components/ui/save-result"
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
      <PageHeader title="Security" trail={[{ label: "Settings", href: "/settings" as Route }]} />
      <SettingsBody>
        <Section
          id="runtime-policy"
          title="Defaults for every project"
          layout="aside"
          description="Checked before an app starts. A deploy that breaks a rule is blocked and names the rule. Projects can add stricter rules."
        >
          {policy.error && !policy.data ? (
            <LoadError error={policy.error} onRetry={() => policy.reload()} what="the safety rules" />
          ) : !policy.data || perms.loading ? (
            <SkeletonLines lines={6} label="Loading the safety rules…" />
          ) : (
            <KeepDraft version={JSON.stringify(policy.data)}><OrgPolicyForm data={policy.data} path={path} canEdit={perms.can("settings:manage")} /></KeepDraft>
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
      aria-label="Organization safety rules"
      onSubmit={async (event) => {
        event.preventDefault()
        const attempt = startSave(event)
        setPending(true)
        try {
          await api.put(path, draft)
          attempt.saved("They apply from the next deploy.")
          await invalidate(path, (key) => key.endsWith("/runtime-policy"))
        } catch (caught) {
          attempt.failed(errorMessage(caught))
        } finally {
          setPending(false)
        }
      }}
    >
      {!canEdit ? <p className={styles.note}>Ask an organization admin to change them.</p> : null}
      <p className={styles.note}>
        The first four rules protect the server itself. Turning one off only takes effect on servers and clusters a Kubeify admin has set aside for this organization (“Exclusive use” in the server’s settings). On shared ones they always apply.
      </p>
      <ul className={styles.policyList} aria-label="Rules">
        {policyRules.map((rule) => (
          <li key={rule.key} className={styles.policyRow}>
            <SwitchField label={rule.label} description={rule.help} checked={draft[rule.key]} onCheckedChange={(checked: boolean) => setDraft((current) => ({ ...current, [rule.key]: checked }))} disabled={!canEdit} />
          </li>
        ))}
      </ul>
      <SaveBar canEdit={canEdit} dirty={dirty} pending={pending} primary saveLabel="Save safety rules" />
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
        <PageHeader title="Safety rules and limits" trail={trail} />
        {missing ? <Notice title="This project doesn’t exist, or you don’t have access to it." /> : <LoadError error={detail.error} onRetry={() => detail.reload()} what="the project" />}
      </>
    )
  }
  return (
    <>
      <PageHeader title="Safety rules and limits" trail={trail} description={project ? `For every environment of ${project.name}.` : undefined} />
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
      title="Safety rules"
      layout="aside"
      description={
        <>
          Starts from the{" "}
          <Link href={"/settings/runtime-policy" as Route} className="link">
            organization’s defaults
          </Link>
          . Rules that differ from them are marked. This project can be stricter, and only an organization admin can allow what the organization blocks.
        </>
      }
    >
      {policy.error && !policy.data ? (
        <LoadError error={policy.error} onRetry={() => policy.reload()} what="the safety rules" />
      ) : !policy.data ? (
        <SkeletonLines lines={6} label="Loading the safety rules…" />
      ) : (
        <KeepDraft version={JSON.stringify(policy.data.overrides)}><ProjectPolicyForm data={policy.data} path={path} canEdit={canEdit} canLoosen={canLoosen} /></KeepDraft>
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
      aria-label="Project safety rules"
      onSubmit={async (event) => {
        event.preventDefault()
        const attempt = startSave(event)
        setPending(true)
        try {
          const body = Object.fromEntries(policyRules.map((rule) => [rule.key, overrides[rule.key] ?? null]))
          await api.put(path, body)
          attempt.saved("They apply from the next deploy.")
          await invalidate(path)
        } catch (caught) {
          attempt.failed(errorMessage(caught))
        } finally {
          setPending(false)
        }
      }}
    >
      {!canEdit ? <p className={styles.note}>Ask an organization admin to change them.</p> : null}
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
            <li key={rule.key} className={`${styles.policyRow} ${styles.policyRowReset}`}>
              <div>
                <SwitchField
                  label={rule.label}
                  description={
                    <>
                      {rule.help}
                      <span className={styles.policyMeta}>
                        {override === null ? null : <span>{override === orgValue ? `Set here, same as the organization (${orgValue ? "on" : "off"})` : override ? "Stricter here than in the organization" : "Looser here than in the organization"}</span>}
                        {loosens || wasLoosened ? <span className={styles.loosened}>Only an organization admin can keep or change this.</span> : null}
                        {lockedOn && canEdit && !loosens ? <span>Only an organization admin can turn it off.</span> : null}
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
      <SaveBar canEdit={canEdit} dirty={dirty} pending={pending} primary saveLabel="Save safety rules" />
    </form>
  )
}
