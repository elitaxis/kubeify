"use client"

import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { Disclosure } from "@/components/ui/disclosure"
import { FormField, NumberField, SwitchField } from "@/components/ui/forms"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { startSave } from "@/components/ui/save-result"
import { RequireInstancePermission } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { HostMaintenancePolicy, HostMaintenancePolicyUpdate, VulnerabilityScanPolicy } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import styles from "@/features/shared/screens.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]
const HOST_POLICY = "/host-maintenance/policy"
const SCAN_POLICY = "/vulnerability-scanning/policy"

// Security updates for all of Kubeify (decisions n70–n72): server packages patched automatically in maintenance
// windows, and vulnerability scans of deployed images. Servers can override the first on their Updates tab.
export function SecurityUpdatesScreen() {
  return (
    <>
      <PageHeader title="Updates" trail={trail} />
      <SettingsBody>
        <RequireInstancePermission permission="instance:servers" title="You can’t change these settings." reason="Kubeify admins who manage servers change them.">
          <HostPolicy />
          <ScanPolicy />
        </RequireInstancePermission>
      </SettingsBody>
    </>
  )
}

function HostPolicy() {
  const policy = useApi<HostMaintenancePolicy>(HOST_POLICY)
  if (policy.error && !policy.data) return <LoadError error={policy.error} onRetry={() => policy.reload()} what="the server update settings" />
  if (!policy.data) return <SkeletonLines lines={4} label="Loading the server update settings…" />
  return <KeepDraft version={JSON.stringify(policy.data)}><HostPolicyForm data={policy.data} /></KeepDraft>
}

function HostPolicyForm({ data }: { data: HostMaintenancePolicy }) {
  const [auto, setAuto] = useState(data.auto_security_updates)
  const [docker, setDocker] = useState(data.auto_security_include_docker)
  const [saving, setSaving] = useState(false)
  const dirty = auto !== data.auto_security_updates || docker !== data.auto_security_include_docker
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault()
        const attempt = startSave(event)
        setSaving(true)
        try {
          const body: HostMaintenancePolicyUpdate = { auto_security_updates: auto, auto_security_include_docker: docker }
          await api.put(HOST_POLICY, body)
          attempt.saved()
          await invalidate(HOST_POLICY)
        } catch (caught) {
          attempt.failed(errorMessage(caught))
        } finally {
          setSaving(false)
        }
      }}
    >
      <Section
        id="host-packages"
        title="Server packages"
        description="Installs security updates inside each server’s maintenance window. Servers without one are left alone, and each server can choose for itself."
        layout="aside"
      >
        <div className={styles.form}>
          <SwitchField
            label="Install security updates automatically"
            description="Operating system, kernel, WireGuard and Tailscale packages. A new kernel waits for a reboot you confirm."
            checked={auto}
            onCheckedChange={(checked: boolean) => setAuto(checked)}
          />
          <SwitchField
            label="Include Docker and containerd"
            description="Updating them stops the server’s apps and starts them again, databases first."
            checked={docker}
            disabled={!auto}
            onCheckedChange={(checked: boolean) => setDocker(checked)}
          />
          <SaveBar dirty={dirty} pending={saving} primary />
        </div>
      </Section>
    </form>
  )
}

function ScanPolicy() {
  const policy = useApi<VulnerabilityScanPolicy>(SCAN_POLICY)
  if (policy.error && !policy.data) return <LoadError error={policy.error} onRetry={() => policy.reload()} what="the image scanning settings" />
  if (!policy.data) return <SkeletonLines lines={4} label="Loading the image scanning settings…" />
  return <KeepDraft version={JSON.stringify(policy.data)}><ScanPolicyForm data={policy.data} /></KeepDraft>
}

function ScanPolicyForm({ data }: { data: VulnerabilityScanPolicy }) {
  const [form, setForm] = useState(data)
  const [saving, setSaving] = useState(false)
  const dirty = JSON.stringify(form) !== JSON.stringify(data)
  const invalid = form.interval_hours < 6 || form.interval_hours > 720
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault()
        const attempt = startSave(event)
        setSaving(true)
        try {
          await api.put(SCAN_POLICY, form)
          attempt.saved()
          await invalidate(SCAN_POLICY)
        } catch (caught) {
          attempt.failed(errorMessage(caught))
        } finally {
          setSaving(false)
        }
      }}
    >
      <Section
        id="image-scanning"
        title="Image scanning"
        description={
          <>
            Checks deployed images after each deploy and on a schedule. To open pull requests or issues for high and critical findings, choose an installation under{" "}
            <Link className="link" href={"/settings/integrations/github" as Route}>GitHub Apps</Link>.
          </>
        }
        layout="aside"
      >
        <div className={styles.form}>
          <SwitchField label="Scan deployed images" checked={form.enabled} onCheckedChange={(checked: boolean) => setForm((f) => ({ ...f, enabled: checked }))} />
          <FormField label="Scan again every" description="New vulnerabilities are found in images that haven’t changed." error={invalid ? "Enter 6 to 720 hours." : undefined}>
            <NumberField value={form.interval_hours} onValueChange={(value: number | null) => setForm((f) => ({ ...f, interval_hours: value ?? 24 }))} min={6} max={720} unit="hours" disabled={!form.enabled} />
          </FormField>
          <Disclosure title="How scanning works">
            <p className={styles.muted}>
              Scans look at operating system packages and language dependencies. They run on the app’s server at low priority, one at a time. Each server keeps a vulnerability database of about 2 GB; servers that can’t download it show scans as unavailable.
            </p>
          </Disclosure>
          <SaveBar dirty={dirty} pending={saving} saveDisabled={invalid} primary />
        </div>
      </Section>
    </form>
  )
}
