import { useSelector } from "@tanstack/react-form"
import { saveForm, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { Link } from "@/components/ui/link"
import { Disclosure } from "@/components/ui/disclosure"
import { NumberField } from "@/components/ui/forms"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { RequireInstancePermission } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import type { HostMaintenancePolicy, HostMaintenancePolicyUpdate, VulnerabilityScanPolicy } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import styles from "@/features/shared/screens.module.css"
import { linkTo } from "@/lib/links"

const trail = [{ label: "Settings", link: linkTo({ to: "/settings" }) }]
const HOST_POLICY = "/host-maintenance/policy"
const SCAN_POLICY = "/vulnerability-scanning/policy"
// What is refused is said on the save row, not at a field.
const errorsFor = () => ({})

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
  const form = useAppForm({
    defaultValues: { auto_security_updates: data.auto_security_updates, auto_security_include_docker: data.auto_security_include_docker },
    onSubmit: async ({ value }) => {
      const body: HostMaintenancePolicyUpdate = value
      await api.put(HOST_POLICY, body)
      void invalidate(HOST_POLICY)
    },
  })
  const { auto_security_updates: auto, auto_security_include_docker: docker } = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = auto !== data.auto_security_updates || docker !== data.auto_security_include_docker
  return (
    <form onSubmit={saveForm(form, { errorsFor })}>
      <Section
        id="host-packages"
        title="Server packages"
        description="Installs security updates inside each server’s maintenance window. Servers without one are left alone, and each server can choose for itself."
        layout="aside"
      >
        <div className={styles.form}>
          <form.AppField name="auto_security_updates">
            {(field) => (
              <field.Switch
                label="Install security updates automatically"
                description="Operating system, kernel, WireGuard and Tailscale packages. A new kernel waits for a reboot you confirm."
              />
            )}
          </form.AppField>
          <form.AppField name="auto_security_include_docker">
            {(field) => (
              <field.Switch label="Include Docker and containerd" description="Updating them stops the server’s apps and starts them again, databases first." disabled={!auto} />
            )}
          </form.AppField>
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
  const form = useAppForm({
    defaultValues: data,
    onSubmit: async ({ value }) => {
      await api.put(SCAN_POLICY, value)
      void invalidate(SCAN_POLICY)
    },
  })
  const values = useSelector(form.store, (state) => state.values)
  const saving = useSelector(form.store, (state) => state.isSubmitting)
  const dirty = JSON.stringify(values) !== JSON.stringify(data)
  const invalid = values.interval_hours < 6 || values.interval_hours > 720
  return (
    <form onSubmit={saveForm(form, { errorsFor })}>
      <Section
        id="image-scanning"
        title="Image scanning"
        description={
          <>
            Checks deployed images after each deploy and on a schedule. To open pull requests or issues for high and critical findings, choose an installation under{" "}
            <Link className="link" to="/settings/integrations/github">GitHub Apps</Link>.
          </>
        }
        layout="aside"
      >
        <div className={styles.form}>
          <form.AppField name="enabled">{(field) => <field.Switch label="Scan deployed images" />}</form.AppField>
          <form.AppField name="interval_hours">
            {(field) => (
              <field.Box label="Scan again every" description="New vulnerabilities are found in images that haven’t changed." error={invalid ? "Enter 6 to 720 hours." : undefined}>
                <NumberField value={field.state.value} onValueChange={(value: number | null) => field.handleChange(value ?? 24)} min={6} max={720} unit="hours" disabled={!values.enabled} />
              </field.Box>
            )}
          </form.AppField>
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
