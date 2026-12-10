"use client"

import type { Route } from "next"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { FormField, NumberField, SwitchField } from "@/components/ui/forms"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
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

// Security updates for the whole instance (decisions n80–n82): host packages patched automatically in maintenance
// windows, and vulnerability scans of deployed images. Servers can override the first on their Updates tab.
export function SecurityUpdatesScreen() {
  return (
    <>
      <PageHeader title="Security updates" trail={trail} />
      <SettingsBody>
        <RequireInstancePermission permission="instance:servers" title="You can’t change these settings." reason="Instance admins who manage servers change them.">
          <HostPolicy />
          <ScanPolicy />
        </RequireInstancePermission>
      </SettingsBody>
    </>
  )
}

function HostPolicy() {
  const policy = useApi<HostMaintenancePolicy>(HOST_POLICY)
  if (policy.error && !policy.data) return <LoadError error={policy.error} onRetry={() => policy.reload()} what="the maintenance policy" />
  if (!policy.data) return <SkeletonLines lines={4} label="Loading the maintenance policy…" />
  return <HostPolicyForm key={JSON.stringify(policy.data)} data={policy.data} />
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
        setSaving(true)
        try {
          const body: HostMaintenancePolicyUpdate = { auto_security_updates: auto, auto_security_include_docker: docker }
          await api.put(HOST_POLICY, body)
          notify.success("Saved")
          await invalidate(HOST_POLICY)
        } catch (caught) {
          notify.error("Couldn’t save", { description: errorMessage(caught) })
        } finally {
          setSaving(false)
        }
      }}
    >
      <Section
        id="host-packages"
        title="Server packages"
        description="Installs security updates of each server’s packages inside its maintenance window, verified and rolled back like any update. Nothing reboots on its own: a new kernel waits for a reboot you confirm. Servers without a maintenance window are left alone, and each server can choose for itself."
        layout="aside"
      >
        <div className={styles.panel}>
          <SwitchField
            label="Install security updates automatically"
            description="OS, kernel, WireGuard and Tailscale packages marked as security updates."
            checked={auto}
            onCheckedChange={(checked: boolean) => setAuto(checked)}
          />
          <SwitchField
            label="Include Docker and containerd"
            description="Updating them stops the server’s workloads and starts them again, databases first."
            checked={docker}
            disabled={!auto}
            onCheckedChange={(checked: boolean) => setDocker(checked)}
          />
          <div>
            <Button type="submit" variant="primary" disabled={!dirty || saving}>
              Save
            </Button>
          </div>
        </div>
      </Section>
    </form>
  )
}

function ScanPolicy() {
  const policy = useApi<VulnerabilityScanPolicy>(SCAN_POLICY)
  if (policy.error && !policy.data) return <LoadError error={policy.error} onRetry={() => policy.reload()} what="the scanning policy" />
  if (!policy.data) return <SkeletonLines lines={4} label="Loading the scanning policy…" />
  return <ScanPolicyForm key={JSON.stringify(policy.data)} data={policy.data} />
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
        setSaving(true)
        try {
          await api.put(SCAN_POLICY, form)
          notify.success("Saved")
          await invalidate(SCAN_POLICY)
        } catch (caught) {
          notify.error("Couldn’t save", { description: errorMessage(caught) })
        } finally {
          setSaving(false)
        }
      }}
    >
      <Section
        id="image-scanning"
        title="Image scanning"
        description="Checks the images resources run for known vulnerabilities in OS packages and language dependencies, after each deploy and again on a schedule. Scans run on the resource’s server at low priority, one at a time. Each server keeps a vulnerability database of about 2 GB; servers that can’t download it show scans as unavailable."
        layout="aside"
      >
        <div className={styles.panel}>
          <SwitchField label="Scan deployed images" checked={form.enabled} onCheckedChange={(checked: boolean) => setForm((f) => ({ ...f, enabled: checked }))} />
          <FormField label="Scan again every (hours)" description="New vulnerabilities are published against images that didn’t change." error={invalid ? "6 to 720 hours." : undefined}>
            <NumberField value={form.interval_hours} onValueChange={(value: number | null) => setForm((f) => ({ ...f, interval_hours: value ?? 24 }))} min={6} max={720} disabled={!form.enabled} />
          </FormField>
          <div>
            <Button type="submit" variant="primary" disabled={!dirty || invalid || saving}>
              Save
            </Button>
          </div>
        </div>
      </Section>
    </form>
  )
}
