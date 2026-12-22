"use client"

import Link from "next/link"
import { Plus, RotateCw } from "lucide-react"
import { useState, type ReactNode } from "react"
import { TopbarSlotProvider } from "@/components/shell/topbar-slot"
import { BrandMark } from "@/components/shell/brand"
import { ActivityFeed } from "@/components/ui/activity"
import { ApprovalCard } from "@/components/ui/approval-card"
import { Button } from "@/components/ui/button"
import { buttonClass } from "@/components/ui/button-class"
import { Copyable, Ref } from "@/components/ui/copyable"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { DeployStages } from "@/components/ui/deploy-stages"
import { ActionMenu } from "@/components/ui/action-menu"
import { ConfirmDialog, DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { ChangeList, DiffView } from "@/components/ui/diff-view"
import { EmptyState } from "@/components/ui/empty-state"
import { Tag } from "@/components/ui/tag"
import { CheckboxField, CodeField, FieldRow, FormField, LabelsInput, NumberField, RadioField, ReferenceInput, SearchInput, Segmented, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import { LogViewer } from "@/components/ui/log-viewer"
import { UsageMeter } from "@/components/ui/meter"
import { Sparkline } from "@/components/ui/sparkline"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { RESOURCE_TABS, ResourceTabs, SERVER_TABS, tabsFrom } from "@/components/ui/resource-tabs"
import { SaveBar } from "@/components/ui/save-bar"
import { startSave } from "@/components/ui/save-result"
import { Section } from "@/components/ui/section"
import { SecretValue } from "@/components/ui/secret-value"
import { SidePanel } from "@/components/ui/side-panel"
import { Skeleton, SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { TerminalFrame, TerminalPlaceholder } from "@/components/ui/terminal-frame"
import { notify } from "@/components/ui/toast"
import { Hint } from "@/components/ui/tooltip"
import { activity, deployments, envAfter, envBefore, mockRoutes, pendingChanges, references, resources, sampleLog, SAMPLE_NOTE, type SampleResource } from "./fixtures"
import { SampleTag } from "./sample-tag"
import { ButtonStates, ChoiceStates, FieldStates } from "./states"
import styles from "./gallery.module.css"

const sections = [
  ["foundations", "Foundations"],
  ["actions", "Actions"],
  ["forms", "Forms"],
  ["data", "Data"],
  ["feedback", "Status and feedback"],
  ["structure", "Page structure"],
  ["overlays", "Dialogs"],
  ["operations", "Operations"],
  ["mocks", "Screen mocks"],
] as const

export function Specimen({ name, note, children }: { name: string; note?: string; children: ReactNode }) {
  return (
    <div className={styles.specimen}>
      <div className={styles.specimenHead}>
        <span className={styles.specimenName}>{name}</span>
        {note ? <span className={styles.specimenNote}>{note}</span> : null}
      </div>
      <div className={styles.specimenBody}>{children}</div>
    </div>
  )
}

const swatches = [
  ["--color-bg", "Background", "#FCFCFB", "#0F0F0E"],
  ["--color-bg-sunken", "Sunken", "#F5F5F3", "#141413"],
  ["--color-surface", "Surface", "#FFFFFF", "#171716"],
  ["--color-fill-hover", "Hover", "#F0F0EE", "#1B1B1A"],
  ["--color-border", "Line", "#E7E7E4", "#262624"],
  ["--color-border-strong", "Line, strong", "#D3D3CF", "#363633"],
  ["--color-fill-current", "Current item", "#E6E6E2", "#292927"],
  ["--color-button", "Button", "#FFFFFF", "#20201F"],
  ["--color-track", "Pick-one track", "#F0F0EE", "#1C1C1B"],
  ["--color-raised", "Chosen segment", "#FFFFFF", "#30302D"],
  ["--color-control-edge", "Control edge", "#8A8A85", "#6A6A66"],
  ["--color-text", "Text", "#121212", "#EDEDEA"],
  ["--color-text-2", "Text 2", "#52524E", "#ACACA7"],
  ["--color-text-3", "Text 3", "#6B6B66", "#8A8A85"],
  ["--color-ink", "Ink", "#121212", "#EDEDEA"],
  ["--color-ok", "Healthy", "#1E8A4C", "#45B97A"],
  ["--color-warn", "Warning", "#B86E00", "#E0A33A"],
  ["--color-bad", "Failing", "#CC3326", "#EF6A5C"],
  ["--color-busy", "In progress", "#2B62D9", "#6E9DF7"],
  ["--color-idle", "Idle", "#A3A39E", "#6A6A66"],
] as const

const typeScale = [
  ["24 / 32 · 600", "var(--text-xl)", "var(--leading-xl)", 600, "Sign-in title"],
  ["20 / 28 · 600", "var(--text-lg)", "var(--leading-lg)", 600, "Page and dialog titles"],
  ["15 / 24 · 600", "var(--text-md)", "var(--leading-md)", 600, "Page sections and empty states"],
  ["13 / 20 · 600", "var(--text-sm)", "var(--leading-sm)", 600, "Panel and settings sections"],
  ["13 / 20 · 500", "var(--text-sm)", "var(--leading-sm)", 500, "Names, labels and buttons"],
  ["13 / 20 · 400", "var(--text-sm)", "var(--leading-sm)", 400, "Body, statuses and table values"],
  ["12 / 16 · 400", "var(--text-xs)", "var(--leading-xs)", 400, "Column headers, hints, timestamps"],
] as const

const space = [
  ["--space-1", "4"],
  ["--space-2", "8"],
  ["--space-3", "12"],
  ["--space-4", "16"],
  ["--space-5", "24"],
  ["--space-6", "32"],
  ["--space-7", "40"],
  ["--space-8", "48"],
  ["--space-9", "64"],
] as const

const radii = [
  ["--radius-xs", "3", "tags"],
  ["--radius-sm", "4", "parts"],
  ["--radius-md", "6", "controls"],
  ["--radius-lg", "8", "popups"],
  ["--radius-xl", "10", "dialogs"],
] as const

const legend: { tone: Tone; label: string }[] = [
  { tone: "success", label: "Running, 3 of 3 healthy" },
  { tone: "warning", label: "Degraded, 1 of 2 healthy" },
  { tone: "danger", label: "Failed at build" },
  { tone: "progress", label: "Deploying, copy 2 of 3" },
  { tone: "pending", label: "Waiting for approval" },
  { tone: "idle", label: "Idle, next run 02:00 UTC" },
]

const resourceColumns: Column<SampleResource>[] = [
  { key: "name", header: "Name", cell: (row) => <StackedCell primary={row.name} secondary={row.image} mono={row.imageMono} />, sortValue: (row) => row.name },
  { key: "kind", header: "Type", cell: (row) => row.kind, sortValue: (row) => row.kind, muted: true, hideOnNarrow: true },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} detail={row.detail} />, sortValue: (row) => row.status },
  { key: "deployed", header: "Deployed", cell: (row) => row.deployedLabel, sortValue: (row) => row.deployedMinutesAgo, align: "end", muted: true, hideOnNarrow: true },
]

type Deployment = (typeof deployments)[number]
const deploymentColumns: Column<Deployment>[] = [
  { key: "number", header: "Deploy", cell: (row) => `#${row.number}`, sortValue: (row) => row.number, width: "6rem" },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} />, sortValue: (row) => row.status, width: "9rem" },
  { key: "message", header: "Commit", cell: (row) => row.message, sortValue: (row) => row.message },
  { key: "sha", header: "SHA", cell: (row) => row.commit, mono: true, muted: true, width: "6rem", hideOnNarrow: true },
  { key: "author", header: "By", cell: (row) => row.author, sortValue: (row) => row.author, muted: true, width: "6rem", hideOnNarrow: true },
  { key: "duration", header: "Took", cell: (row) => `${Math.floor(row.durationSeconds / 60)}m ${row.durationSeconds % 60}s`, sortValue: (row) => row.durationSeconds, align: "end", width: "5rem" },
]

const mocks: { href: string; title: string; note: string }[] = [
  { href: mockRoutes.setup, title: "First-run setup", note: "Create the owner account on a fresh install" },
  { href: mockRoutes.signIn, title: "Sign in", note: "Password, passkey, GitHub and SSO" },
  { href: mockRoutes.overview, title: "Overview", note: "The org at a glance: counts, what needs attention, projects, deploys, servers, backups" },
  { href: mockRoutes.projects, title: "Projects", note: "The list, with a filter" },
  { href: mockRoutes.project, title: "Project overview", note: "Environments, approval, resources, Activity" },
  { href: mockRoutes.create, title: "Add a resource", note: "The ranked list, detection, and Resume after a failed step" },
  { href: mockRoutes.app, title: "App resource", note: "Overview tab with the current deploy" },
  { href: mockRoutes.deployLog, title: "Deploy log", note: "A deploy in progress and its build output" },
  { href: mockRoutes.servers, title: "Servers", note: "Capacity at a glance" },
  { href: mockRoutes.server, title: "Server overview", note: "Workloads, updates and usage" },
  { href: "/_gallery/screens/server-pool", title: "Servers (Phase 2)", note: "The real list, with sample servers" },
  { href: "/_gallery/screens/server-host", title: "Server (Phase 2)", note: "The real overview: usage, mesh, firewall, events" },
  { href: "/_gallery/screens/resource-sample", title: "Resource (Phase 3)", note: "The real resource tabs: release timeline, copies, deployments, logs, terminal" },
  { href: "/_gallery/screens/deployment-sample", title: "Deploy (Phase 3)", note: "The real deploy page: stages, live build log, config diff" },
  { href: "/_gallery/screens/backups-sample", title: "Backups (Phase 7)", note: "Health by resource, missed schedules, history, destinations" },
  { href: "/_gallery/screens/backup-sample", title: "Backup (Phase 7)", note: "Copies, checksums, restore test, restores" },
  { href: "/_gallery/screens/resource-backups-sample", title: "Resource backups (Phase 7)", note: "Schedules and the point-in-time list" },
  { href: "/_gallery/screens/self-backup-sample", title: "Kubeify’s own backups (Phase 7)", note: "Recovery key, schedule, history, disaster recovery" },
]

const sparkStart = Date.UTC(2026, 11, 1, 12)
const sparkPoints = Array.from({ length: 97 }, (_, index) => ({
  at: new Date(sparkStart + index * 15 * 60_000).toISOString(),
  value: Math.max(3, 14 + Math.sin(index / 5) * 6 + (index > 70 && index < 76 ? 40 : 0)),
}))

const stableLog = sampleLog(2400)

function SampleSettings() {
  const [stored, setStored] = useState("api")
  const [name, setName] = useState(stored)
  const [saving, setSaving] = useState(false)
  return (
    <form
      aria-label="Sample settings"
      className={styles.stack}
      onSubmit={async (event) => {
        event.preventDefault()
        const attempt = startSave(event)
        setSaving(true)
        await new Promise((resolve) => setTimeout(resolve, 500))
        if (name === "fail") attempt.failed("Another app has this name.")
        else {
          setStored(name)
          attempt.saved("It applies with the next deploy.")
        }
        setSaving(false)
      }}
    >
      <FormField label="Name" width="md">
        <TextInput name="sample-name" value={name} onValueChange={(value: string) => setName(value)} />
      </FormField>
      <SaveBar dirty={name !== stored} pending={saving} onDiscard={() => setName(stored)} />
    </form>
  )
}

export function KitGallery() {
  const [code, setCode] = useState("")
  const [registration, setRegistration] = useState("disabled")
  const [deployCreate, setDeployCreate] = useState(true)
  const [confirming, setConfirming] = useState(false)
  const [panel, setPanel] = useState(false)
  const [tab, setTab] = useState("overview")
  const [replicas, setReplicas] = useState<number | null>(3)
  return (
    <>
      <PageHeader title="Design kit" crumb="Design kit" topbarEnd={<SampleTag />} description={`${SAMPLE_NOTE} This route only exists in development builds and builds made with KUBEIFY_GALLERY=1.`} />
      <nav aria-label="Gallery sections" className={styles.toc}>
        <ul className={styles.tocList}>
          {sections.map(([id, label]) => (
            <li key={id}>
              <a href={`#${id}-title`} className={styles.tocLink}>
                {label}
              </a>
            </li>
          ))}
        </ul>
      </nav>

      <Section id="foundations" title="Foundations" description="Ink on near-white, one type scale, hairline rules">
        <div className={styles.specimens}>
          <Specimen name="Color" note="Light / dark. Every text pair passes AA; checked by pnpm check:contrast.">
            <div className={styles.swatches}>
              {swatches.map(([token, name, light, dark]) => (
                <div key={token} className={styles.swatch}>
                  <span className={styles.chip} style={{ background: `var(${token})` }} />
                  <span className={styles.swatchText}>
                    <span className={styles.swatchName}>{name}</span>
                    <span className="mono faint">
                      {light} / {dark}
                    </span>
                  </span>
                </div>
              ))}
            </div>
          </Specimen>
          <Specimen name="Type" note="Geist and Geist Mono, tabular numbers everywhere">
            <div className={styles.typeScale}>
              {typeScale.map(([meta, size, leading, weight, use]) => (
                <div key={meta} className={styles.typeRow}>
                  <span className={styles.typeMeta}>{meta}</span>
                  <span style={{ fontSize: size, lineHeight: leading, fontWeight: weight, letterSpacing: weight === 600 ? "var(--tracking-title)" : undefined }}>{use}</span>
                </div>
              ))}
              <div className={styles.typeRow}>
                <span className={styles.typeMeta}>Mono 12 / 20</span>
                <span className="mono">ghcr.io/larchwood/api:4.12.1 · 10.42.0.12:5432 · 9c1e4b2 · O0 Il1</span>
              </div>
            </div>
          </Specimen>
          <Specimen name="Space and radius" note="8px grid with a 4px half step; one corner scale">
            <div className={styles.spaceScale}>
              {space.map(([token, px]) => (
                <div key={token} className={styles.spaceRow}>
                  <span className={styles.typeMeta}>{px}</span>
                  <span className={styles.spaceBar} style={{ width: `var(${token})` }} />
                </div>
              ))}
            </div>
            <div className={styles.row}>
              <BrandMark />
              {radii.map(([token, px, use]) => (
                <span key={token} className={styles.radius} style={{ borderRadius: `var(${token})` }}>
                  {px} · {use}
                </span>
              ))}
            </div>
          </Specimen>
          <Specimen name="Status" note="A 6px dot and a plain sentence. The words carry the meaning.">
            <ul className={styles.legend}>
              {legend.map((item) => (
                <li key={item.tone}>
                  <Status tone={item.tone} label={item.label} />
                </li>
              ))}
            </ul>
          </Specimen>
          <Specimen name="Status, with detail" note="The detail is quieter; a full sentence stays one">
            <ul className={styles.legend}>
              <li>
                <Status tone="success" label="Running" detail="3 of 3 healthy" />
              </li>
              <li>
                <Status tone="warning" label="No self-backup destination is configured." detail="Add an instance destination below." />
              </li>
            </ul>
          </Specimen>
        </div>
      </Section>

      <Section id="actions" title="Actions" description="One solid primary per view">
        <div className={styles.specimens}>
          <Specimen name="Button" note="primary · secondary · ghost · danger-secondary; sm, md, lg">
            <div className={styles.row}>
              <Button variant="primary">
                <RotateCw aria-hidden="true" />
                Redeploy
              </Button>
              <Button>
                <Plus aria-hidden="true" />
                Add domain
              </Button>
              <Button variant="ghost">View logs</Button>
              <Button variant="danger-secondary">Delete app</Button>
              <Button size="sm">Restart</Button>
              <Button disabledReason="A clean-up is running now.">Clean up</Button>
              <Button disabled focusableWhenDisabled aria-describedby="rollback-reason">
                Roll back
              </Button>
              <span id="rollback-reason" className="faint">
                No earlier deploy to roll back to.
              </span>
            </div>
          </Specimen>
          <Specimen name="Button states" note="Rest, hover, pressed, focus, disabled and pending for every variant, plus sizes">
            <ButtonStates />
          </Specimen>
          <Specimen name="Hint" note="A tooltip with the action’s shortcut">
            <div className={styles.row}>
              <Hint hint="Redeploy the current image" shortcut="mod+shift+d" className={buttonClass()}>
                Redeploy
              </Hint>
              <Tag>Protected</Tag>
            </div>
          </Specimen>
        </div>
      </Section>

      <Section id="forms" title="Forms" description="The label above, the control as wide as what goes in it, the message and the hint under it">
        <div className={styles.grid2}>
          <div className={styles.stack}>
            <FormField label="App name" width="md" description="Lowercase letters, numbers and dashes.">
              <TextInput mono defaultValue="api" name="app-name" />
            </FormField>
            <FormField label="Description" optional>
              <TextInput name="app-description" />
            </FormField>
            <FormField label="Health check path" error="Start the path with a slash, like /healthz.">
              <TextInput mono defaultValue="healthz" name="health-path" />
            </FormField>
            <FieldRow>
              <FormField label="Copies">
                <NumberField value={replicas} onValueChange={(value: number | null) => setReplicas(value)} min={0} max={20} name="replicas" stepper />
              </FormField>
              <FormField label="Memory" description="Per copy.">
                <NumberField defaultValue={null} min={16} unit="MB" name="memory" placeholder="No limit" arrowStep={64} />
              </FormField>
              <FormField label="Port">
                <NumberField defaultValue={8080} min={1} max={65535} name="port" format={{ useGrouping: false }} />
              </FormField>
              <Button>Add port</Button>
            </FieldRow>
            <FormField label="Deleted projects and environments" description="They can be restored until then.">
              <NumberField defaultValue={30} min={1} unit="days" name="soft-delete-days" />
            </FormField>
            <FormField label="Backup must be newer than">
              <NumberField defaultValue={36} min={1} unit="hours" name="backup-age" />
            </FormField>
            <FieldRow>
              <FormField label="Keep backups for">
                <NumberField defaultValue={7} min={1} unit="days" name="keep-days" />
              </FormField>
              <FormField label="Time limit">
                <NumberField defaultValue={600} min={1} unit="seconds" name="limit-seconds" />
              </FormField>
            </FieldRow>
            <FormField label="Region">
              <SelectInput
                name="region"
                defaultValue="ams"
                options={[
                  { value: "ams", label: "Amsterdam (ams-1, ams-2)" },
                  { value: "fra", label: "Frankfurt (fra-1)" },
                  { value: "any", label: "Any server with room" },
                ]}
              />
            </FormField>
            <SearchInput aria-label="Filter resources" placeholder="Filter resources" name="kit-filter" />
          </div>
          <div className={styles.stack}>
            <SwitchField label="Require approval for production" description="A Maintainer approves each deploy before it starts." defaultChecked />
            <SwitchField label="Zero-downtime deploys" description="Wait for health checks before stopping old copies." />
            <FormField label="Build source">
              <Segmented
                aria-label="Build source"
                defaultValue="dockerfile"
                options={[
                  { value: "dockerfile", label: "Dockerfile" },
                  { value: "image", label: "Image" },
                  { value: "buildpack", label: "Buildpack" },
                ]}
              />
            </FormField>
            <FormField label="DATABASE_URL" description="Type $ to reference another resource’s variable.">
              <ReferenceInput
                references={references}
                defaultValue={[{ type: "ref", value: "postgres.DATABASE_URL", label: "postgres.DATABASE_URL" }, "?pool=20"]}
                placeholder="Value or $reference"
              />
            </FormField>
            <FormField label="Labels" description="key=value. Space or Enter adds one; Backspace removes the last.">
              <LabelsInput defaultValue={["zone=ams", "tier=edge"]} onValueChange={() => {}} placeholder="zone=ams" />
            </FormField>
          </div>
          <div className={styles.stack}>
            <CodeField label="Authentication code" value={code} onValueChange={setCode} description="From your authenticator app." />
            <RadioField
              label="Sign-up"
              name="kit-registration"
              value={registration}
              onValueChange={setRegistration}
              options={[
                { value: "disabled", label: "Invite only", description: "New accounts come only from an invite." },
                { value: "open", label: "Open", description: "Anyone who can reach this instance can sign up." },
              ]}
            />
          </div>
          <div className={styles.stack}>
            <CheckboxField label="deploy:create" mono description="Trigger deploys." checked={deployCreate} onCheckedChange={setDeployCreate} />
            <CheckboxField label="deploy:approve" mono description="Approve deploys to protected environments." checked={false} onCheckedChange={() => notify("Sample only")} disabled />
          </div>
        </div>
        <div className={styles.specimens}>
          <Specimen name="SaveBar" note="Appears with a change; says how the save went in its own place. Name it “fail” to see a refusal.">
            <SampleSettings />
          </Specimen>
          <Specimen name="Field states" note="Every field type in every state; hover and focus are forced on this page">
            <FieldStates />
          </Specimen>
          <Specimen name="Choice states" note="Switch, checkbox, radio and segmented control">
            <ChoiceStates />
          </Specimen>
        </div>
      </Section>

      <Section id="data" title="Data" description="Ruled tables and key-value lists on one left edge">
        <div className={styles.specimens}>
          <Specimen name="DataTable" note="Sort from the headers; rowHref makes the whole row open a page">
            <DataTable label="Resources in production" columns={resourceColumns} rows={resources} rowKey={(row) => row.id} rowHref={() => mockRoutes.app} defaultSort={{ key: "name", direction: "ascending" }} />
          </Specimen>
          <Specimen name="DataTable, open row and pinned column" note="selectedKey marks the row whose details are open; a table wider than its frame keeps its first column in place">
            <div className={styles.narrowTable}>
              <DataTable label="Resources, narrow" columns={resourceColumns} rows={resources} rowKey={(row) => row.id} rowHref={() => mockRoutes.app} selectedKey={resources[1]?.id} />
            </div>
          </Specimen>
          <Specimen name="DataTable, virtualized" note="240 deploys; only the rows in view render">
            <DataTable label="Deploy history" columns={deploymentColumns} rows={deployments} rowKey={(row) => row.id} height="20rem" dense footer={<span>{deployments.length} deploys</span>} />
          </Specimen>
          <div className={styles.grid2}>
            <Specimen name="DataTable, loading">
              <DataTable label="Domains loading" columns={resourceColumns.slice(0, 3)} rows={[]} rowKey={(row) => row.id} loading />
            </Specimen>
            <Specimen name="DataTable, empty">
              <DataTable label="Domains" columns={resourceColumns.slice(0, 3)} rows={[]} rowKey={(row) => row.id} empty="No domains yet." />
            </Specimen>
          </div>
          <div className={styles.grid2}>
            <Specimen name="DetailList">
              <DetailList
                items={[
                  { term: "Image", value: <span className="mono">ghcr.io/larchwood/api:4.12.1</span> },
                  { term: "Resource ID", value: <Copyable value="app_7f3k2q" label="resource ID" /> },
                  { term: "Internal", value: <Copyable value="http://api.production.internal:8080" label="internal URL" /> },
                  { term: "Servers", value: "ams-1, ams-2" },
                ]}
              />
            </Specimen>
            <Specimen name="UsageMeter" note="Ink until it’s high, then the status color">
              <div className={styles.stack}>
                <UsageMeter label="CPU" value={38} max={100} capacity="1.5 cores" />
                <UsageMeter label="Memory" value={0.9} max={1.5} unit="GB" />
                <UsageMeter label="Disk" value={35.2} max={40} unit="GB" note="Unused images take 9.2 GB" />
                <div className={styles.row}>
                  <UsageMeter label="Disk on fra-1" value={88} max={100} variant="compact" />
                  <UsageMeter label="CPU on ams-1" value={31} max={100} variant="compact" />
                </div>
              </div>
            </Specimen>
            <Specimen name="Sparkline" note="History under a reading: 0 to max, one line in ink, hover for a value">
              <Sparkline label="CPU over the last 24 hours" points={sparkPoints} max={100} format={(value) => `${Math.round(value)}%`} />
            </Specimen>
          </div>
          <Specimen name="DeployStages, steps" note="A deploy in progress">
            <DeployStages
              label="Deploy #1483 stages"
              stages={[
                { name: "Waiting", tone: "success", duration: "0:04" },
                { name: "Build", tone: "progress", duration: "1:12" },
                { name: "Upload", tone: "idle" },
                { name: "Start", tone: "idle" },
                { name: "Healthy", tone: "idle" },
              ]}
            />
          </Specimen>
          <Specimen name="DeployStages, proportional" note="A finished deploy; each stage as wide as it took">
            <DeployStages
              label="Deploy #1482 stages"
              layout="proportional"
              stages={[
                { name: "Waiting", tone: "success", duration: "0:02" },
                { name: "Build", tone: "success", duration: "1:48" },
                { name: "Upload", tone: "success", duration: "0:21" },
                { name: "Start", tone: "success", duration: "1:12" },
                { name: "Healthy", tone: "success", duration: "0:30" },
              ]}
            />
          </Specimen>
          <Specimen name="DeployStages, rollback and failure" note="Skipped stages fold into the next caption; a failed stage ends the line">
            <div className={styles.stack}>
              <DeployStages
                label="Deploy #1484 stages"
                layout="proportional"
                stages={[
                  { name: "Waiting", tone: "success", duration: "0:01" },
                  { name: "Build", tone: "idle", duration: "Skipped", skipped: true },
                  { name: "Upload", tone: "idle", duration: "Skipped", skipped: true },
                  { name: "Start", tone: "success", duration: "0:48" },
                  { name: "Healthy", tone: "success", duration: "0:20" },
                ]}
              />
              <DeployStages
                label="Deploy #1485 stages"
                layout="proportional"
                stages={[
                  { name: "Waiting", tone: "success", duration: "0:02" },
                  { name: "Build", tone: "danger", duration: "0:54" },
                  { name: "Upload", tone: "idle" },
                  { name: "Start", tone: "idle" },
                  { name: "Healthy", tone: "idle" },
                ]}
              />
            </div>
          </Specimen>
        </div>
      </Section>

      <Section id="feedback" title="Status and feedback" description="Notices stay on the page; toasts pass">
        <div className={styles.specimens}>
          <Specimen name="Notice">
            <div className={styles.stack}>
              <Notice tone="pending" title="A newer deploy is waiting for approval" action={<Button size="sm">Review</Button>}>
                Requested by mira 7 min ago · changes 2 variables
              </Notice>
              <Notice tone="danger" title="The last deploy failed at build">
                <code>cargo build</code> exited with code 101. The previous deploy is still serving traffic.
              </Notice>
              <Notice tone="success" title="Backup restored and verified">
                postgres, 14.2 GB, into staging in 3 min 12 s.
              </Notice>
            </div>
          </Specimen>
          <Specimen name="Toast" note="A status mark, what happened, one line of detail, one action. The same words twice stay one toast.">
            <div className={styles.row}>
              <Button onClick={() => notify.success("Deploy queued", { description: "api 4.12.1 to staging, #1483" })}>Show success</Button>
              <Button
                onClick={() =>
                  notify.error("Couldn’t restart worker", {
                    description: "ams-2 didn’t answer within 30 s.",
                    action: { label: "Try again", onAction: () => notify("Restart requested") },
                  })
                }
              >
                Show error
              </Button>
              <Button onClick={() => notify.success("Backup finished", { description: "postgres, 14.2 GB", action: { label: "View backup", href: "#feedback-title" } })}>Show an action</Button>
              <Button onClick={() => notify.warning("Created api, not deployed", { description: "A deploy freeze is on until Monday 08:00." })}>Show warning</Button>
              <Button onClick={() => notify("Restart requested")}>Show plain</Button>
              <Button
                onClick={() =>
                  notify.promise(() => new Promise((resolve) => setTimeout(resolve, 1800)), {
                    loading: "Testing the connection…",
                    success: "The connection works",
                    error: "Couldn’t connect",
                  })
                }
              >
                Show loading
              </Button>
            </div>
          </Specimen>
          <div className={styles.grid2}>
            <Specimen name="Skeleton">
              <div className={styles.stack}>
                <Skeleton width="40%" height="1.25rem" />
                <SkeletonLines lines={3} label="Loading resource" />
              </div>
            </Specimen>
            <Specimen name="EmptyState" note="A title, one short line, one primary action">
              <EmptyState id="gallery-empty" title="No domains yet" action={{ label: "Add domain", onAction: () => notify("Add domain opens here") }}>
                Until you add one, api is reachable only inside the project.
              </EmptyState>
            </Specimen>
          </div>
        </div>
      </Section>

      <Section id="structure" title="Page structure" description="Topbar, page head, tabs, sections">
        <div className={styles.specimens}>
          <Specimen name="PageHeader" note="Breadcrumbs in the topbar; title, status and facts; the one primary action">
            <div className={styles.frame}>
              <TopbarSlotProvider slots={null}>
                <PageHeader
                  title="api"
                  trail={[{ label: "Projects" }, { label: "larchwood" }, { label: "production", locked: true }]}
                  status={<Status tone="success" label="Running" detail="3 of 3 healthy" />}
                  meta={
                    <>
                      <span>App</span>
                      <span className="mono">ghcr.io/larchwood/api:4.12.1</span>
                    </>
                  }
                  actions={<Button variant="primary">Redeploy</Button>}
                />
              </TopbarSlotProvider>
            </div>
          </Specimen>
          <Specimen name="Section" note="Title, a short aside, an action at the end">
            <Section id="gallery-section" title="Domains" description="2" actions={<Button size="sm">Add domain</Button>} />
          </Specimen>
          <Specimen name="Tag" note="A fixed property, never status">
            <span className={styles.row}>
              <Tag>Protected</Tag>
              <Tag>Control plane</Tag>
            </span>
          </Specimen>
          <Specimen name="ResourceTabs" note="Apps, databases and cron jobs">
            <ResourceTabs label="Resource" tabs={tabsFrom(RESOURCE_TABS)} value={tab} onValueChange={setTab}>
              {(value) => <p className="faint">The {value} panel renders here.</p>}
            </ResourceTabs>
          </Specimen>
          <Specimen name="ResourceTabs, server">
            <ResourceTabs label="Server" tabs={tabsFrom(SERVER_TABS)} defaultValue="workloads">
              {(value) => <p className="faint">The {value} panel renders here.</p>}
            </ResourceTabs>
          </Specimen>
        </div>
      </Section>

      <Section id="overlays" title="Dialogs" description="Focused tasks; destructive actions need the name typed">
        <div className={styles.row}>
          <TaskDialog
            trigger={{ label: "Add domain" }}
            title="Add a domain"
            description="Traffic for this domain goes to api in production."
            submitLabel="Add domain"
            onSubmit={() => {
              notify.success("Domain added", { description: "Waiting for DNS to point at ams-1." })
            }}
          >
            <FormField label="Domain" description="Like api.example.com.">
              <TextInput mono name="domain" type="text" inputMode="url" placeholder="api.example.com" spellCheck={false} />
            </FormField>
          </TaskDialog>
          <DestructiveConfirm
            resourceName="postgres"
            resourceKind="database"
            actionLabel="Delete database"
            consequences={[
              "Stops postgres and removes both copies of it.",
              "Deletes the volume with 14.2 GB of data. Backups are kept for 30 days.",
              "api and worker lose their DATABASE_URL reference.",
            ]}
            onConfirm={() => {
              notify("postgres deleted", { description: "Sample only: nothing was deleted." })
            }}
          />
          <Button onClick={() => setConfirming(true)}>Rotate keys</Button>
          <Button onClick={() => setPanel(true)}>Open details</Button>
          <ActionMenu
            label="Actions for staging"
            items={[
              { id: "rename", label: "Rename", onSelect: () => notify("Rename opens here") },
              { id: "delete", label: "Delete", danger: true, separated: true, onSelect: () => notify("Delete asks for the name") },
            ]}
          />
        </div>
        <ConfirmDialog
          open={confirming}
          onOpenChange={setConfirming}
          title="Rotate data keys?"
          description="New secrets use the new keys. Existing secrets keep working."
          confirmLabel="Rotate keys"
          onConfirm={() => {
            notify("Sample only: nothing was rotated.")
          }}
        />
        <SidePanel open={panel} onOpenChange={setPanel} title={<span className="mono">environment.update</span>} description="2026-12-02 14:21:07 UTC">
          <DetailList items={[{ term: "Actor", value: "mira@larchwood.example" }, { term: "Target", value: "environment production" }]} />
        </SidePanel>
      </Section>

      <Section id="operations" title="Operations" description="Diffs, logs, terminals, Activity, approvals, IDs and secrets">
        <div className={styles.specimens}>
          <div className={styles.grid2}>
            <Specimen name="ApprovalCard">
              <ApprovalCard
                id="approval-sample"
                title="Deploy api 4.12.1 to production"
                requester="mira"
                requestedLabel="7 min ago"
                summary="2 variables changed"
                expiresLabel="expires in 23 h"
                policy="Needs 1 Maintainer approval. You are a Maintainer."
                emphasis
                change={<ChangeList label="Variable changes" changes={pendingChanges} />}
                onApprove={() => {
                  notify.success("Approved", { description: "Deploy #1483 starts now." })
                }}
              />
            </Specimen>
            <Specimen name="ActivityFeed" note="Dots only on events worth a second look">
              <ActivityFeed days={activity} />
            </Specimen>
          </div>
          <Specimen name="DiffView" note="Config before and after">
            <DiffView label="api · production · environment" before={envBefore} after={envAfter} />
          </Specimen>
          <Specimen name="LogViewer" note="2,400 lines, virtualized; Enter finds the next match; follows until you scroll up">
            <LogViewer label="Runtime log for api" lines={stableLog} height="22rem" status="api in production, all copies" fileName="api-production" />
          </Specimen>
          <Specimen name="TerminalFrame" note="xterm.js mounts into the host later">
            <TerminalFrame target={["api", "production", "ams-1"]} connection={{ tone: "success", label: "Connected" }} height="12rem" note="Audited" actions={<Button size="sm" variant="ghost">Disconnect</Button>}>
              <TerminalPlaceholder
                lines={[
                  { text: "Connected to api-7f9c4-2xk8q on ams-1 as app (uid 1000).", dim: true },
                  { prompt: "$", text: "ls /app" },
                  { text: "api  config  migrations" },
                ]}
              />
            </TerminalFrame>
          </Specimen>
          <div className={styles.grid2}>
            <Specimen name="Copyable">
              <div className={styles.stack}>
                <span>
                  <Copyable value="dpl_k2m9x1" label="deploy ID" />
                </span>
                <span>
                  Commit <Ref>9c1e4b2</Ref>
                </span>
                <Copyable variant="block" label="join command" value="curl -fsSL https://kubeify.example.net/join.sh | sudo sh -s -- --token kj_1s_8Fq2c0VtRz9mWx4L --ca-sha256 3b1f…9e0c" />
              </div>
            </Specimen>
            <Specimen name="SecretValue" note="Reveal asks the server; hides again after 30 s">
              <DetailList
                items={[
                  {
                    term: "STRIPE_KEY",
                    value: <SecretValue label="STRIPE_KEY" onReveal={() => new Promise((resolve) => setTimeout(() => resolve("sk_test_51Hb…sample"), 300))} />,
                  },
                  {
                    term: "DB_PASSWORD",
                    value: <SecretValue label="DB_PASSWORD" canReveal={false} deniedReason="Revealing needs the Admin role." onReveal={() => Promise.reject(new Error("denied"))} />,
                  },
                ]}
              />
            </Specimen>
          </div>
        </div>
      </Section>

      <Section id="mocks" title="Screen mocks" description="Static targets for later phases, not wired to the API">
        <ul className={styles.mockList}>
          {mocks.map((mock) => (
            <li key={mock.href}>
              <Link href={mock.href as typeof mockRoutes.project} className={styles.mockLink}>
                <span className={styles.mockTitle}>{mock.title}</span>
                <span className={styles.mockNote}>{mock.note}</span>
              </Link>
            </li>
          ))}
        </ul>
      </Section>
    </>
  )
}
