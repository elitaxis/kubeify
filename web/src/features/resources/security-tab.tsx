import { useState } from "react"
import { useFilters } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { Copyable } from "@/components/ui/copyable"
import { ConfirmDialog } from "@/components/ui/dialog"
import { Segmented } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status, type Tone } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { addressOf } from "@/lib/links"
import { useResourceLinks } from "./links"
import { controlRefusal, requestLink, triggerRelease } from "@/features/deploy-controls/model"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ImageVulnerabilities, ResourceVulnerabilities, SeverityCounts, VulnerabilityFinding, VulnerabilitySeverity } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative, plural } from "@/lib/format"
import { useResource } from "./resource-screen"
import styles from "./security.module.css"

export const vulnerabilitiesKey = (id: string) => `/resources/${id}/vulnerabilities`

const SEVERITIES: { key: VulnerabilitySeverity; label: string; tone: Tone }[] = [
  { key: "critical", label: "Critical", tone: "danger" },
  { key: "high", label: "High", tone: "warning" },
  { key: "medium", label: "Medium", tone: "idle" },
  { key: "low", label: "Low", tone: "idle" },
  { key: "unknown", label: "Not rated", tone: "idle" },
]
const severityOf = (key: VulnerabilitySeverity) => SEVERITIES.find((s) => s.key === key) ?? SEVERITIES[4]!

// Where a finding was found, in words: "python-pkg" is a Python package. Unknown kinds become readable words.
const packageKinds: Record<string, string> = {
  os: "System package",
  "python-pkg": "Python package",
  "node-pkg": "Node.js package",
  gemspec: "Ruby package",
  bundler: "Ruby package",
  jar: "Java package",
  pom: "Java package",
  gobinary: "Go program",
  gomod: "Go package",
  "rust-binary": "Rust program",
  cargo: "Rust package",
  composer: "PHP package",
  "dotnet-core": ".NET package",
  nuget: ".NET package",
  "conda-pkg": "Conda package",
}

export function packageKind(source: string): string {
  const known = packageKinds[source]
  if (known) return known
  const words = source.replace(/-pkg$/, " package").replace(/[-_]/g, " ").trim()
  return words ? `${words.charAt(0).toUpperCase()}${words.slice(1)}` : "Package"
}

// Server reasons are clauses ("the server is offline"); shown as sentences.
function sentence(text: string): string {
  const t = text.trim()
  return t ? `${t.charAt(0).toUpperCase()}${t.slice(1)}${/[.!?]$/.test(t) ? "" : "."}` : t
}

// The Security tab: what the latest scan of the release's images found, and the one action that picks up fixes
// (a rebuild against updated base images, or a redeploy that resolves the image's tag again). Decisions n71, n72.
export function SecurityTab() {
  const { resource } = useResource()
  if (resource.kind === "volume") return <p className={styles.muted}>Storage has no images to scan.</p>
  return <SecurityPanel />
}

function SecurityPanel() {
  const { resource, perms, reload } = useResource()
  const links = useResourceLinks()
  const key = vulnerabilitiesKey(resource.id)
  const scan = useApi<ResourceVulnerabilities>(key)
  const data = scan.data
  usePolling(data?.scanning ? key : null, 5000)
  const [scanning, setScanning] = useState(false)
  const [fixing, setFixing] = useState(false)
  const canOperate = perms.can("resource:operate")
  const canDeploy = perms.can("deploy:create")

  const rescan = async () => {
    setScanning(true)
    try {
      await api.post(`${key}/scan`)
      await invalidate(key)
      announce("Scan queued")
    } catch (caught) {
      notify.error("Couldn’t start a scan", { description: errorMessage(caught) })
    } finally {
      setScanning(false)
    }
  }

  const fixLabel = data?.fix_action === "rebuild" ? "Rebuild with fresh base images…" : "Redeploy the latest image…"
  const scannedAt = data?.scanned_at
  const scanner = data?.images.find((i) => i.scanner)?.scanner
  const database = data?.images.find((i) => i.database_updated_at)?.database_updated_at

  return (
    <div className={styles.stack}>
      <Section
        id="vulnerabilities"
        title="Vulnerabilities"
        description={
          data?.scanning
            ? "Scanning…"
            : scannedAt
              ? `Scanned ${formatRelative(scannedAt).toLowerCase()}`
              : undefined
        }
        actions={
          data && ["ok", "pending", "unavailable", "failed"].includes(data.state) ? (
            <span className={styles.actions}>
              {canOperate ? (
                <Button size="sm" variant="secondary" onClick={() => void rescan()} pending={scanning || data.scanning}>
                  Scan again
                </Button>
              ) : null}
              {canDeploy && data.fix_action ? (
                <Button size="sm" variant="secondary" onClick={() => setFixing(true)}>
                  {fixLabel}
                </Button>
              ) : null}
            </span>
          ) : null
        }
      >
        {scan.error && !data ? (
          <LoadError error={scan.error} onRetry={() => scan.reload()} what="the scan results" />
        ) : !data ? (
          <SkeletonLines lines={5} label="Loading the scan results…" />
        ) : (
          <>
            <Results data={data} />
            {scanner || database ? (
              <p className={styles.muted}>
                {scanner ? `Scanned with ${scanner}.` : ""}
                {scanner && database ? " " : ""}
                {database ? `Its list of known vulnerabilities is from ${formatDateTime(database)}.` : ""}
              </p>
            ) : null}
          </>
        )}
      </Section>
      {fixing && data?.fix_action ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open) setFixing(false)
          }}
          title={data.fix_action === "rebuild" ? "Rebuild with fresh base images?" : "Redeploy the latest image?"}
          description={
            data.fix_action === "rebuild"
              ? "A normal deploy of the current settings, built from scratch so base images and packages are downloaded fresh. The new version is scanned once it’s running."
              : "A normal deploy of the current settings. The image’s version tag is looked up again, so a republished tag with fixes is downloaded. The new version is scanned once it’s running."
          }
          confirmLabel={data.fix_action === "rebuild" ? "Rebuild" : "Redeploy"}
          onConfirm={async () => {
            try {
              const outcome = await triggerRelease(`/resources/${resource.id}/deploy`, data.fix_action === "rebuild" ? { refresh_base: true } : {})
              notify.success(outcome.kind === "request" ? "Waiting for approval" : `Deploying ${resource.name}`, {
                action:
                  outcome.kind === "request"
                    ? { label: "Open the request", href: addressOf(requestLink(outcome.request.id)) }
                    : { label: `View deploy #${outcome.deployment.number}`, href: addressOf(links.deployment(resource.id, outcome.deployment.id)) },
              })
              setFixing(false)
              await Promise.all([reload(), invalidate(`/resources/${resource.id}/deployments`)])
            } catch (caught) {
              const refusal = controlRefusal(caught)
              throw new Error(refusal ? refusal.detail : errorMessage(caught))
            }
          }}
        />
      ) : null}
    </div>
  )
}

function Results({ data }: { data: ResourceVulnerabilities }) {
  switch (data.state) {
    case "disabled":
      return <p className={styles.muted}>Image scanning is turned off in this Kubeify. A Kubeify admin can turn it on in Settings, Security updates.</p>
    case "kubernetes":
      return <p className={styles.muted}>Images of Kubernetes deployments aren’t scanned.</p>
    case "no_release":
      return <p className={styles.muted}>Not deployed yet. The image is scanned after the first deploy.</p>
    case "no_images":
      return <p className={styles.muted}>Nothing to scan: this version doesn’t run an image with an exact version (digest).</p>
  }
  const never = data.images.every((i) => !i.scanned_at)
  return (
    <div className={styles.content}>
      {data.images
        .filter((i) => i.state === "unavailable" || i.state === "failed")
        .map((i) => (
          <Notice key={i.digest} tone="warning" title={noticeTitle(i)}>
            {i.error ? sentence(i.error) : "No reason given."}
            {i.scanned_at && i.state !== "ok" && i.counts && i.counts.critical + i.counts.high + i.counts.medium + i.counts.low + i.counts.unknown > 0 ? " The results below are from the previous scan." : ""}
          </Notice>
        ))}
      {never ? (
        <p className={styles.muted}>{data.scanning ? "The first scan is running. Results appear here in a few minutes." : "Not scanned yet."}</p>
      ) : (
        <>
          <Counts counts={data.counts} fixable={data.fixable} />
          {data.images.length > 1 ? (
            data.images.map((image) => <ImageFindings key={`${image.component ?? ""}:${image.digest}`} image={image} heading />)
          ) : data.images[0] ? (
            <ImageFindings image={data.images[0]} />
          ) : null}
        </>
      )}
    </div>
  )
}

function noticeTitle(image: { state: string; reason?: string | null }): string {
  if (image.reason === "agent_outdated") return "The scanner needs a newer Kubeify agent on the server"
  return image.state === "unavailable" ? "Scanning isn’t available on this server right now" : "The last scan failed"
}

function Counts({ counts, fixable }: { counts: SeverityCounts; fixable: SeverityCounts }) {
  return (
    <dl className={styles.counts} aria-label="Vulnerabilities by severity">
      {SEVERITIES.map((s) => (
        <div key={s.key} className={styles.count} data-severity={s.key}>
          <dt>
            <Status tone={counts[s.key] > 0 ? s.tone : "idle"} label={s.label} />
          </dt>
          <dd>
            <span className={`mono ${styles.number}`}>{counts[s.key]}</span>
            <span className={styles.fixable}>{fixable[s.key] > 0 ? `${fixable[s.key]} fixable` : "—"}</span>
          </dd>
        </div>
      ))}
    </dl>
  )
}

function ImageFindings({ image, heading = false }: { image: ImageVulnerabilities; heading?: boolean }) {
  const fixableCount = image.fixable.critical + image.fixable.high + image.fixable.medium + image.fixable.low + image.fixable.unknown
  const [{ show }, setFilter] = useFilters({ show: fixableCount > 0 ? "fixable" : "all" })
  const columns: Column<VulnerabilityFinding>[] = [
    {
      key: "severity",
      header: "Severity",
      cell: (row) => <Status tone={severityOf(row.severity).tone} label={severityOf(row.severity).label} />,
    },
    {
      key: "id",
      header: "Vulnerability",
      cell: (row) => (
        <StackedCell
          primary={
            row.url ? (
              <a className="link mono" href={row.url} target="_blank" rel="noreferrer noopener" translate="no">
                {row.id}
                <span className="visually-hidden"> (opens in a new tab)</span>
              </a>
            ) : (
              <span className="mono" translate="no">
                {row.id}
              </span>
            )
          }
          secondary={row.title ?? undefined}
          hideSecondaryOnNarrow
        />
      ),
    },
    {
      key: "package",
      header: "Package",
      cell: (row) => <StackedCell primary={<span className="mono" translate="no">{row.package}</span>} secondary={packageKind(row.source)} hideSecondaryOnNarrow />,
    },
    { key: "installed", header: "Installed", cell: (row) => <span className={`mono ${styles.version}`}>{row.installed}</span>, hideOnNarrow: true },
    {
      key: "fixed",
      header: "Fixed in",
      filter: (row) => Boolean(row.fixed),
      cell: (row) => (row.fixed ? <span className={`mono ${styles.version}`}>{row.fixed}</span> : <span className={styles.muted}>No fix yet</span>),
    },
  ]
  const label = image.component ? `Findings in ${image.component}` : "Findings"
  return (
    <div className={styles.image}>
      <div className={styles.imageHead}>
        {heading ? (
          <h3 className={styles.imageTitle}>
            <span translate="no">{image.component ?? "Main image"}</span>
          </h3>
        ) : null}
        <span className={`mono ${styles.imageRef}`} translate="no" title={image.image}>
          {image.image.split("@")[0]}
          {image.os ? <span className={styles.muted}> · {image.os}</span> : null}
        </span>
        <span className={styles.muted}>
          Exact version (digest) <Copyable value={image.digest} label="exact image version" display={image.digest.replace(/^(sha256:[0-9a-f]{12}).*$/, "$1")} />
        </span>
        <Segmented
          aria-label={`Show ${image.component ?? "image"} findings`}
          value={show}
          onValueChange={(v: string | null) => setFilter("show", v === "all" ? "all" : "fixable")}
          options={[
            { value: "fixable", label: "Fixable" },
            { value: "all", label: "All" },
          ]}
        />
      </div>
      <DataTable
        label={label}
        columns={columns}
        rows={image.findings}
        filters={{ fixed: show === "fixable" ? show : "" }}
        rowKey={(row) => `${row.id}:${row.package}:${row.installed}`}
        empty={show === "fixable" ? "Nothing fixable among the most severe findings." : "No vulnerabilities found."}
        dense
      />
      {image.more_findings > 0 ? (
        <p className={styles.muted}>
          The {plural(image.findings.length, "most severe finding is", "most severe findings are")} listed; {plural(image.more_findings, "other", "others")} aren’t.
        </p>
      ) : null}
    </div>
  )
}
