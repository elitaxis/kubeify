"use client"

import type { Route } from "next"
import Link from "next/link"
import { Plus, RotateCcw } from "lucide-react"
import { useState, type ReactNode } from "react"
import { BrandMark } from "@/components/shell/brand"
import { ActivityFeed } from "@/components/ui/activity"
import { ApprovalCard } from "@/components/ui/approval-card"
import { Button } from "@/components/ui/button"
import { Copyable, Ref } from "@/components/ui/copyable"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DeployStages } from "@/components/ui/deploy-stages"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { DiffView } from "@/components/ui/diff-view"
import { EmptyState } from "@/components/ui/empty-state"
import { FormField, NumberField, ReferenceInput, Segmented, SelectInput, SwitchField, TextInput } from "@/components/ui/forms"
import { LogViewer } from "@/components/ui/log-viewer"
import { UsageMeter } from "@/components/ui/meter"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { RESOURCE_TABS, ResourceTabs, SERVER_TABS, tabsFrom } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { SecretValue } from "@/components/ui/secret-value"
import { Skeleton, SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import type { Tone } from "@/components/ui/symbol"
import { TerminalFrame, TerminalPlaceholder } from "@/components/ui/terminal-frame"
import { notify } from "@/components/ui/toast"
import { Hint } from "@/components/ui/tooltip"
import { buttonClass } from "@/components/ui/button"
import { activity, deployments, envAfter, envBefore, references, resources, sampleLog, SAMPLE_NOTE, type SampleResource } from "./fixtures"
import styles from "./gallery.module.css"

const sections = [
  ["foundations", "Foundations"],
  ["actions", "Actions"],
  ["forms", "Forms"],
  ["data", "Data"],
  ["feedback", "Status and Feedback"],
  ["navigation", "Page Structure"],
  ["overlays", "Dialogs"],
  ["operations", "Operations"],
  ["mocks", "Screen Mocks"],
] as const

export function Specimen({ name, note, children }: { name: string; note?: string; children: ReactNode }) {
  return (
    <div className={styles.specimen}>
      <div className={styles.specimenHead}>
        <span className={styles.specimenName}>{name}</span>
        {note ? <span className={styles.specimenNote}>{note}</span> : null}
      </div>
      {children}
    </div>
  )
}

const swatches = [
  ["--color-rail", "Rail", "Woodland tint behind navigation"],
  ["--color-bg", "Sheet", "Map paper: every page"],
  ["--color-bg-sunken", "Well", "Logs, terminals, diffs, tracks"],
  ["--color-surface", "Surface", "Inputs, popups, dialogs"],
  ["--color-text", "Ink", "Text and primary marks"],
  ["--color-text-muted", "Ink, muted", "Secondary text"],
  ["--color-border", "Hairline", "Decorative separation"],
  ["--color-border-strong", "Edge", "Control edges (3:1)"],
  ["--color-accent", "Overprint", "Action, location, focus, change"],
  ["--color-contour", "Contour", "Decorative linework only"],
  ["--color-success", "Healthy", "Status"],
  ["--color-warning", "Degraded", "Status"],
  ["--color-danger", "Failing", "Status, destructive"],
  ["--color-idle", "Idle", "Status"],
] as const

const typeScale = [
  ["--text-xl", "26 / semibold", "Page title"],
  ["--text-lg", "20 / semibold", "Dialog and empty-state title"],
  ["--text-md", "16 / semibold", "Section title, navigation"],
  ["--text-base", "14 / regular", "Body and controls"],
  ["--text-sm", "13 / regular", "Labels, secondary text, status"],
  ["--text-xs", "12 / medium", "Timestamps, references, hints"],
] as const

const legend: { tone: Tone; label: string; meaning: string }[] = [
  { tone: "success", label: "Running", meaning: "Disc: healthy" },
  { tone: "warning", label: "Degraded", meaning: "Triangle: needs a look" },
  { tone: "danger", label: "Failing", meaning: "Diamond: broken" },
  { tone: "idle", label: "Stopped", meaning: "Ring: not running, by design" },
  { tone: "progress", label: "Deploying", meaning: "Half disc: change in progress" },
  { tone: "pending", label: "Waiting for approval", meaning: "Open diamond: waiting on a person" },
]

const resourceColumns: Column<SampleResource>[] = [
  {
    key: "name",
    header: "Name",
    cell: (row) => (
      <span translate="no" style={{ fontWeight: 600 }}>
        {row.name}
      </span>
    ),
    sortValue: (row) => row.name,
  },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} detail={row.detail} />, sortValue: (row) => row.status },
  { key: "kind", header: "Kind", cell: (row) => row.kind, sortValue: (row) => row.kind, muted: true },
  { key: "image", header: "Image", cell: (row) => row.image, mono: true, muted: true },
  { key: "deployed", header: "Deployed", cell: (row) => row.deployedLabel, sortValue: (row) => row.deployedMinutesAgo, align: "end", muted: true },
]

type Deployment = (typeof deployments)[number]
const deploymentColumns: Column<Deployment>[] = [
  { key: "number", header: "Deploy", cell: (row) => <Ref>{`#${row.number}`}</Ref>, sortValue: (row) => row.number, width: "6rem" },
  { key: "status", header: "Status", cell: (row) => <Status tone={row.tone} label={row.status} />, sortValue: (row) => row.status, width: "11rem" },
  { key: "message", header: "Commit", cell: (row) => row.message, sortValue: (row) => row.message },
  { key: "sha", header: "SHA", cell: (row) => row.commit, mono: true, muted: true, width: "6rem" },
  { key: "author", header: "By", cell: (row) => row.author, sortValue: (row) => row.author, muted: true, width: "6rem" },
  { key: "duration", header: "Took", cell: (row) => `${Math.floor(row.durationSeconds / 60)}m ${row.durationSeconds % 60}s`, sortValue: (row) => row.durationSeconds, align: "end", mono: true, width: "6rem" },
]

const mocks: { href: string; title: string; note: string }[] = [
  { href: "/_gallery/screens/setup", title: "First-Run Setup", note: "Create the owner account on a fresh install." },
  { href: "/_gallery/screens/sign-in", title: "Sign In", note: "Email and password, with the instance named." },
  { href: "/_gallery/screens/project", title: "Project Overview", note: "Environments, resources, approvals and Activity." },
  { href: "/_gallery/screens/app", title: "App Resource", note: "Overview tab with the current deploy." },
  { href: "/_gallery/screens/deploy-log", title: "Deploy Log", note: "One deploy's stages and build output." },
  { href: "/_gallery/screens/server", title: "Server Overview", note: "Capacity, workloads and pending updates." },
]

const stableLog = sampleLog(2400)

export function KitGallery() {
  const [tab, setTab] = useState("overview")
  const [replicas, setReplicas] = useState<number | null>(3)
  return (
    <>
      <PageHeader title="Design Kit" description="Every component and pattern later screens build on, shown with realistic Kubeify content." />
      <div className={styles.banner}>
        <Notice tone="idle" title="Development gallery">
          {SAMPLE_NOTE} This route only exists in development builds and builds made with <code>KUBEIFY_GALLERY=1</code>.
        </Notice>
      </div>
      <nav aria-label="Gallery sections" className={styles.toc}>
        <ul className={styles.tocList}>
          {sections.map(([id, label]) => (
            <li key={id}>
              <a href={`#${id}-title`}>{label}</a>
            </li>
          ))}
        </ul>
      </nav>

      <Section id="foundations" title="Foundations" description="The survey sheet: map paper, green-black ink, a woodland rail and one revision overprint.">
        <div className={styles.specimens}>
          <Specimen name="Color" note="Each pair is checked by pnpm check:contrast in both themes.">
            <div className={styles.swatches}>
              {swatches.map(([token, name, role]) => (
                <div key={token} className={styles.swatch}>
                  <span className={styles.chip} style={{ background: `var(${token})` }} />
                  <span className={styles.swatchText}>
                    <strong>{name}</strong>
                    <span className="muted">{role}</span>
                    <span className={styles.swatchToken}>{token}</span>
                  </span>
                </div>
              ))}
            </div>
          </Specimen>
          <Specimen name="Type" note="Atkinson Hyperlegible Next and Mono: built so 0/O, 1/l/I and rn/m never blur.">
            <div className={styles.typeScale}>
              {typeScale.map(([token, meta, use]) => (
                <div key={token} className={styles.typeRow}>
                  <span className={styles.typeMeta}>{meta}</span>
                  <span style={{ fontSize: `var(${token})`, fontWeight: token === "--text-xl" || token === "--text-lg" || token === "--text-md" ? 640 : undefined }}>{use}</span>
                </div>
              ))}
              <div className={styles.typeRow}>
                <span className={styles.typeMeta}>mono 13</span>
                <span className="mono">sha256:0f1e9a7c… · 10.42.0.12:5432 · app_7f3k2q · O0 Il1</span>
              </div>
            </div>
          </Specimen>
          <Specimen name="Survey symbols" note="Shape carries the state, so color is never the only signal.">
            <ul className={styles.legend}>
              {legend.map((item) => (
                <li key={item.tone} className={styles.row}>
                  <Status tone={item.tone} label={item.label} detail={item.meaning} />
                </li>
              ))}
            </ul>
          </Specimen>
          <Specimen name="Contour mark">
            <div className={styles.row}>
              <BrandMark className={styles.mark} />
            </div>
          </Specimen>
        </div>
      </Section>

      <Section id="actions" title="Actions" description="One primary per view: the action the screen exists for. Shortcuts show in hints.">
        <div className={styles.specimens}>
          <Specimen name="Button" note="primary · secondary · ghost · danger, in two sizes">
            <div className={styles.row}>
              <Button variant="primary">
                <RotateCcw aria-hidden="true" />
                Redeploy
              </Button>
              <Button>
                <Plus aria-hidden="true" />
                Add Domain
              </Button>
              <Button variant="ghost">View Logs</Button>
              <Button variant="danger">Delete App</Button>
              <Button size="sm">Restart</Button>
              <Button disabled focusableWhenDisabled aria-describedby="rollback-reason">
                Roll Back
              </Button>
              <span id="rollback-reason" className="muted" style={{ fontSize: "var(--text-sm)" }}>
                No earlier deploy to roll back to.
              </span>
            </div>
          </Specimen>
          <Specimen name="Hint" note="Tooltip with the action's shortcut">
            <div className={styles.row}>
              <Hint hint="Redeploy the current image" shortcut="mod+shift+d" className={buttonClass({ variant: "secondary" })}>
                Redeploy
              </Hint>
            </div>
          </Specimen>
        </div>
      </Section>

      <Section id="forms" title="Forms" description="Label above, control, help, then the error in the same place every time.">
        <div className={styles.grid2}>
          <div className={styles.stack}>
            <FormField label="App name" description="Lowercase letters, numbers and dashes. Used in URLs and DNS.">
              <TextInput mono defaultValue="api" name="app-name" />
            </FormField>
            <FormField label="Health check path" error="Start the path with a slash, like /healthz.">
              <TextInput mono defaultValue="healthz" name="health-path" />
            </FormField>
            <FormField label="Replicas" description="Running copies across your servers.">
              <NumberField value={replicas} onValueChange={(value: number | null) => setReplicas(value)} min={0} max={20} name="replicas" />
            </FormField>
            <FormField label="Region">
              <SelectInput
                name="region"
                defaultValue="ams"
                options={[
                  { value: "ams", label: "Amsterdam (ams-1, ams-2)" },
                  { value: "fra", label: "Frankfurt (fra-build-1)" },
                  { value: "any", label: "Any server with room" },
                ]}
              />
            </FormField>
          </div>
          <div className={styles.stack}>
            <SwitchField label="Require approval for production" description="A Maintainer or above approves each deploy before it starts." defaultChecked />
            <SwitchField label="Zero-downtime deploys" description="Start new replicas and wait for health checks before stopping old ones." defaultChecked />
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
                placeholder="Value or $reference…"
              />
            </FormField>
          </div>
        </div>
      </Section>

      <Section id="data" title="Data" description="Tables sort from their headers and virtualize past 50 rows; facts sit in key-value lists.">
        <div className={styles.specimens}>
          <Specimen name="DataTable" note="Sortable, with status in plain language">
            <DataTable label="Resources in production" columns={resourceColumns} rows={resources} rowKey={(row) => row.id} defaultSort={{ key: "name", direction: "ascending" }} />
          </Specimen>
          <Specimen name="DataTable, virtualized" note="240 deploys; only the rows in view render">
            <DataTable
              label="Deploy history"
              columns={deploymentColumns}
              rows={deployments}
              rowKey={(row) => row.id}
              height="20rem"
              footer={<span>{deployments.length} deploys</span>}
            />
          </Specimen>
          <div className={styles.grid2}>
            <Specimen name="DataTable, loading">
              <DataTable label="Domains loading" columns={resourceColumns.slice(0, 3)} rows={[]} rowKey={(row) => row.id} loading />
            </Specimen>
            <Specimen name="DataTable, empty">
              <DataTable label="Domains" columns={resourceColumns.slice(0, 3)} rows={[]} rowKey={(row) => row.id} empty="No domains yet. Add one to route traffic to this app." />
            </Specimen>
          </div>
          <div className={styles.grid2}>
            <Specimen name="DetailList">
              <DetailList
                items={[
                  { term: "Image", value: <span className="mono">ghcr.io/larchwood/api:4.12.1</span> },
                  { term: "Resource ID", value: <Copyable value="app_7f3k2q" label="resource ID" /> },
                  { term: "Internal URL", value: <Copyable value="http://api.production.internal:8080" label="internal URL" /> },
                  { term: "Servers", value: "ams-1, ams-2" },
                ]}
              />
            </Specimen>
            <Specimen name="UsageMeter" note="Hypsometric bands mark the warning and critical ranges">
              <div className={styles.stack}>
                <UsageMeter label="CPU" value={41} max={100} />
                <UsageMeter label="Memory" value={14.6} max={16} unit="GB" note="Above 90% for 25 minutes" />
                <UsageMeter label="Disk" value={71} max={100} />
              </div>
            </Specimen>
          </div>
          <Specimen name="DeployStages" note="Every stage on one baseline at a fixed scale">
            <DeployStages
              label="Deploy #1482 stages"
              stages={[
                { name: "Queued", tone: "success", duration: "0:02" },
                { name: "Build", tone: "success", duration: "1:48" },
                { name: "Push", tone: "success", duration: "0:21" },
                { name: "Roll out", tone: "progress", duration: "0:37" },
                { name: "Healthy", tone: "idle" },
              ]}
            />
          </Specimen>
        </div>
      </Section>

      <Section id="feedback" title="Status and Feedback" description="Status is quiet but always visible. Notices persist on the page; toasts pass.">
        <div className={styles.specimens}>
          <Specimen name="Status">
            <div className={styles.row}>
              <Status tone="success" label="Running" detail="3 of 3 healthy" />
              <Status tone="warning" label="Degraded" detail="1 of 2 healthy" />
              <Status tone="danger" label="Failed at Build" />
              <Status tone="progress" label="Deploying" detail="replica 2 of 3" />
              <Status tone="idle" label="Stopped" />
            </div>
          </Specimen>
          <Specimen name="Notice">
            <div className={styles.stack} style={{ maxWidth: "44rem" }}>
              <Notice tone="warning" title="ams-2 has 3 updates waiting" action={<Button size="sm">Review Updates</Button>}>
                One of them restarts Docker. Kubeify drains the server first.
              </Notice>
              <Notice tone="danger" title="The last deploy failed at Build">
                <span className="mono">pnpm build</span> exited with code 1. The previous deploy is still serving traffic.
              </Notice>
              <Notice tone="success" title="Backup restored and verified">
                postgres, 14.2 GB, restored into staging in 3 min 12 s.
              </Notice>
            </div>
          </Specimen>
          <Specimen name="Toast">
            <div className={styles.row}>
              <Button onClick={() => notify.success("Deploy queued", { description: "api 4.12.1 to staging, #1483" })}>Show Success</Button>
              <Button
                onClick={() =>
                  notify.error("Couldn’t restart worker", {
                    description: "ams-2 didn’t answer within 30 s.",
                    action: { label: "Try Again", onAction: () => notify("Restart requested") },
                  })
                }
              >
                Show Error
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
          </div>
          <Specimen name="EmptyState" note="Explains the section and offers exactly one primary action">
            <EmptyState
              id="gallery-empty"
              title="No Domains Yet"
              seed={6.2}
              action={{ label: "Add Domain", onAction: () => notify("Add Domain opens here") }}
              steps={["Add the domain here.", "Point a CNAME at this server’s address.", "Kubeify issues the certificate once DNS resolves."]}
            >
              <p>Domains route public traffic to this app over HTTPS. Until you add one, it’s reachable only inside the project.</p>
            </EmptyState>
          </Specimen>
        </div>
      </Section>

      <Section id="navigation" title="Page Structure" description="Page header, sections and the fixed resource and server tabs.">
        <div className={styles.specimens}>
          <Specimen name="PageHeader" note="Trail, title with status, facts, and the page's one primary action">
            <PageHeader
              title="api"
              trail={[{ label: "Projects" }, { label: "larchwood" }, { label: "production" }]}
              status={<Status tone="success" label="Running" detail="3 of 3 healthy" size="md" />}
              meta={
                <>
                  <Ref>app_7f3k2q</Ref>
                  <span>Deployed 42 min ago by tomasz</span>
                </>
              }
              actions={<Button variant="primary">Redeploy</Button>}
            />
          </Specimen>
          <Specimen name="ResourceTabs" note="Apps, databases and cron jobs">
            <ResourceTabs label="Resource" tabs={tabsFrom(RESOURCE_TABS)} value={tab} onValueChange={setTab}>
              {(value) => <p className="muted">The {value} panel renders here.</p>}
            </ResourceTabs>
          </Specimen>
          <Specimen name="ResourceTabs, server">
            <ResourceTabs label="Server" tabs={tabsFrom(SERVER_TABS)} defaultValue="workloads">
              {(value) => <p className="muted">The {value} panel renders here.</p>}
            </ResourceTabs>
          </Specimen>
          <Specimen name="Section">
            <Section id="gallery-section" title="Domains" description="Public addresses for this app." actions={<Button size="sm">Add Domain</Button>} />
          </Specimen>
        </div>
      </Section>

      <Section id="overlays" title="Dialogs" description="Dialogs for focused tasks; deleting production things needs the name typed.">
        <div className={styles.row}>
          <TaskDialog
            trigger={{ label: "Add Domain" }}
            title="Add a Domain"
            description="Traffic for this domain goes to api in production."
            submitLabel="Add Domain"
            onSubmit={() => {
              notify.success("Domain added", { description: "Waiting for DNS to point at ams-1." })
            }}
          >
            <FormField label="Domain" description="Like api.example.com.">
              <TextInput mono name="domain" type="text" inputMode="url" placeholder="api.example.com…" spellCheck={false} />
            </FormField>
          </TaskDialog>
          <DestructiveConfirm
            resourceName="postgres"
            resourceKind="database"
            actionLabel="Delete Database"
            consequences={[
              "Stops postgres and removes its 2 replicas.",
              "Deletes the volume with 14.2 GB of data. Backups are kept for 30 days.",
              "api and worker lose their DATABASE_URL reference.",
            ]}
            onConfirm={() => {
              notify("postgres deleted", { description: "Sample only: nothing was deleted." })
            }}
          />
        </div>
      </Section>

      <Section id="operations" title="Operations" description="The parts of the job: diffs, logs, terminals, the Activity feed, approvals, IDs and secrets.">
        <div className={styles.specimens}>
          <Specimen name="DiffView" note="Config before and after">
            <DiffView label="api · production · environment" before={envBefore} after={envAfter} />
          </Specimen>
          <Specimen name="LogViewer" note="2,400 lines, virtualized; search with Enter, follow until you scroll up">
            <LogViewer label="Build log for deploy #1482" lines={stableLog} height="22rem" />
          </Specimen>
          <Specimen name="TerminalFrame" note="xterm.js mounts into the host later">
            <TerminalFrame
              target={["api", "production", "ams-1"]}
              connection={{ tone: "success", label: "Connected" }}
              height="14rem"
              actions={<Button size="sm" variant="ghost">Disconnect</Button>}
            >
              <TerminalPlaceholder
                lines={[
                  { text: "Connected to api-7f9c4 on ams-1 as app (uid 1000).", dim: true },
                  { prompt: "$", text: "node -v" },
                  { text: "v22.11.0" },
                  { prompt: "$", text: "ls /app" },
                  { text: "dist  node_modules  package.json" },
                ]}
              />
            </TerminalFrame>
          </Specimen>
          <div className={styles.grid2}>
            <Specimen name="ActivityFeed" note="Stations joined by a traverse line">
              <ActivityFeed days={activity} />
            </Specimen>
            <Specimen name="ApprovalCard">
              <ApprovalCard
                id="approval-sample"
                title="Deploy api 4.12.1 to production"
                requester="mira"
                requestedLabel="7 minutes ago"
                environment="production"
                reason="Raises worker concurrency for the end-of-month invoice run."
                expiresLabel="Expires in 23 h"
                policy="Production deploys need one approval from a Maintainer or above."
                emphasis
                change={<DiffView label="2 variables changed" before={"WORKER_CONCURRENCY=4\nDATABASE_POOL_SIZE=10"} after={"WORKER_CONCURRENCY=8\nDATABASE_POOL_SIZE=20"} />}
                onApprove={() => {
                  notify.success("Approved", { description: "Deploy #1483 starts now." })
                }}
              />
            </Specimen>
          </div>
          <div className={styles.grid2}>
            <Specimen name="Copyable">
              <div className={styles.stack}>
                <Copyable value="dpl_k2m9x1" label="deploy ID" />
                <Copyable value="postgres://app:••••@postgres.production.internal:5432/larchwood" label="connection string" />
                <Copyable
                  variant="block"
                  label="join command"
                  value="curl -fsSL https://kubeify.example.net/join.sh | sudo sh -s -- --token kj_1s_8Fq2c0VtRz9mWx4L --ca-sha256 3b1f…9e0c"
                />
              </div>
            </Specimen>
            <Specimen name="SecretValue" note="Reveal asks the server; the value hides again after 30 s">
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

      <Section id="mocks" title="Screen Mocks" description="Static targets for later phases. Not real routes, not wired to the API.">
        <ul className={styles.mockList}>
          {mocks.map((mock) => (
            <li key={mock.href}>
              <Link href={mock.href as Route} className={styles.mockLink}>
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
