import { mkdirSync } from "node:fs"
import path from "node:path"
import { randomUUID } from "node:crypto"
import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { review, settledPage } from "../support/ui"

// Security updates (decisions n70–n72) against the real API, without an agent: a detection report with
// security packages and an image scan are seeded (what an agent would have reported); the policies, the
// server's own setting, a rescan request and the fix action go through the real API. The scanner itself is
// covered by `crates/agent/tests/vulnscan.rs` (real Trivy, real Docker).
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-8")}/`
mkdirSync(shots, { recursive: true })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("e2e-sec-host")
const deploymentId = randomUUID()
const digest = `sha256:${"ab12".repeat(16)}`
const image = `mirror.gcr.io/library/python@${digest}`
// The platform image the server runs (what results are keyed by).
const platformDigest = `sha256:${"cd34".repeat(16)}`
let resourceId = ""
let projectId = ""

const report = {
  package_manager: "apt",
  packages: [
    { name: "base-files", current: "13.8", candidate: "13.8+deb13u2", origin: "stable", security: false, advisories: [] },
    { name: "libssl3t64", current: "3.5.1-1", candidate: "3.5.1-1+deb13u1", origin: "trixie-security", security: true, advisories: [] },
    { name: "openssh-server", current: "1:10.0p1-7", candidate: "1:10.0p1-7+deb13u1", origin: "trixie-security", security: true, advisories: [] },
    { name: "linux-image-amd64", current: "6.12.38-1", candidate: "6.12.48-1", origin: "trixie-security", security: true, advisories: [] },
  ],
  installed: {},
  running_kernel: "6.12.38+deb13-amd64",
  newest_kernel: "6.12.38+deb13-amd64",
  reboot_required: false,
  reboot_reasons: [],
  k3s_version: "",
  edge_image: "",
  edge_repo_digests: [],
  warnings: [],
  os_id: "debian",
}

const finding = (id: string, severity: string, pkg: string, installed: string, fixed: string | null, source = "os") => ({
  id,
  severity,
  package: pkg,
  installed,
  fixed,
  source,
  title: `${pkg}: an example vulnerability`,
  url: `https://avd.aquasec.com/nvd/${id.toLowerCase()}`,
})

const summary = {
  os: "debian 12.1",
  counts: { critical: 2, high: 3, medium: 14, low: 9, unknown: 1 },
  fixable: { critical: 1, high: 2, medium: 10, low: 3, unknown: 0 },
  findings: [
    finding("CVE-2024-37371", "critical", "libk5crypto3", "1.20.1-2", "1.20.1-2+deb12u2"),
    finding("CVE-2023-45853", "critical", "zlib1g", "1:1.2.13.dfsg-1", null),
    finding("CVE-2024-6119", "high", "libssl3", "3.0.9-1", "3.0.14-1~deb12u2"),
    finding("GHSA-r9hx-vwmv-q579", "high", "setuptools", "65.5.1", "70.0.0", "python-pkg"),
    finding("CVE-2024-45491", "high", "libexpat1", "2.5.0-1", null),
    finding("CVE-2024-2511", "medium", "libssl3", "3.0.9-1", "3.0.13-1~deb12u1"),
  ],
  more_findings: 23,
}

async function canvas(page: Page) {
  await page.goto(`/projects/${projectId}?environment=production`)
  await settledPage(page)
}

test.beforeAll(async () => {
  // An agent that runs guarded updates: older ones never update automatically.
  sql(
    `INSERT INTO servers (id, name, status, hostname, agent_version, agent_capabilities, os_id, os_version, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '0.1.0', ARRAY['host_update_guarded'], 'debian', '13', '{"docker": {"state": "running", "version": "29.0.0"}, "memory_total_bytes": 8589934592}'::jsonb, now())`,
  )
  sql(`INSERT INTO host_update_scans (server_id, scanned_at, report) VALUES ('${serverId}', now() - interval '20 minutes', $j$${JSON.stringify(report)}$j$::jsonb)`)
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: unique("scanned"), environments: ["production"] })
  projectId = created.project.id
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${projectId}`)
  const production = detail.environments.find((env) => env.slug === "production")!.id
  const resource = await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, {
    kind: "app",
    name: "pyapi",
    placement: { server_id: serverId },
    spec: { source: { type: "image", image: "mirror.gcr.io/library/python:3.11.4-slim" }, ports: [{ container_port: 8000 }] },
  })
  resourceId = resource.id
  await owner.dispose()
  // The release the resource runs, and what the scanner found in its image.
  sql(
    `INSERT INTO deployments (id, org_id, project_id, environment_id, resource_id, server_id, number, trigger, state, image, image_digest, config, created_at, finished_at)
     SELECT '${deploymentId}', org_id, project_id, environment_id, id, '${serverId}', 1, 'deploy', 'succeeded', 'mirror.gcr.io/library/python:3.11.4-slim', '${image}',
            '{"source": {"type": "image"}}'::jsonb, now() - interval '3 hours', now() - interval '3 hours'
     FROM resources WHERE id = '${resourceId}'`,
  )
  sql(`UPDATE resources SET current_deployment_id = '${deploymentId}' WHERE id = '${resourceId}'`)
  sql(
    `INSERT INTO image_vuln_scans (scan_key, key_kind, platform, image_id, scanned_at, scanner_version, db_updated_at, critical, high, fixable_critical, fixable_high, summary)
     VALUES ('${platformDigest}', 'manifest', 'linux/amd64', '${digest}', now() - interval '2 hours', '0.76.2', now() - interval '6 hours', 2, 3, 1, 2, $j$${JSON.stringify(summary)}$j$::jsonb)`,
  )
  sql(
    `INSERT INTO image_scan_targets (image_digest, server_id, image_ref, arch, state, attempted_at, scan_key)
     VALUES ('${digest}', '${serverId}', '${image}', 'x86_64', 'ok', now() - interval '2 hours', '${platformDigest}')`,
  )
})

test.afterAll(() => {
  sql(`DELETE FROM image_scan_targets WHERE image_digest = '${digest}'`)
  sql(`DELETE FROM image_vuln_scans WHERE scan_key = '${platformDigest}'`)
  sql(`UPDATE host_maintenance_policy SET auto_security_updates = false, auto_security_include_docker = false WHERE id = 1`)
  sql(`UPDATE vuln_scan_policy SET enabled = true, interval_hours = 24 WHERE id = 1`)
})

test("pending security updates lead the server's Updates tab, and the server picks its own setting", async ({ page }) => {
  // The notice says what happens to the updates only while the server is connected.
  await page.route(`**/api/v1/servers/${serverId}`, async (route) => {
    const response = await route.fetch()
    await route.fulfill({ response, json: { ...(await response.json()), connected_since: new Date().toISOString() } })
  })
  // A connected server is asked for its disk use, which only a live agent could answer.
  await page.route(`**/api/v1/servers/${serverId}/disk`, (route) =>
    route.fulfill({ json: { disk_total_bytes: 85_899_345_920, disk_available_bytes: 60_000_000_000, disk_low_percent: 10, low: false, docker: null } }),
  )
  await page.goto(`/servers/${serverId}/updates`)
  await settledPage(page)
  const pending = page.getByText("3 security updates waiting")
  await expect(pending).toBeVisible()
  await expect(page.getByText(/turn on automatic security updates below/)).toBeVisible()
  const section = page.getByRole("region", { name: "Automatic security updates" })
  await expect(section).toContainText("Off (default for all servers)")
  await section.getByRole("radio", { name: "Automatically" }).click()
  await expect(section).toContainText("On (set for this server)")
  // On, but there's no maintenance window: nothing installs by itself, and the notice says so.
  await expect(page.getByText(/this server has no maintenance window, so they wait for you/)).toBeVisible()
  await review(page, "server-security-updates", shots)
  await section.getByRole("radio", { name: "Default", exact: true }).click()
  await expect(section).toContainText("Off (default for all servers)")
})

test("Settings, Security updates: the instance policies are saved", async ({ page }) => {
  await page.goto("/settings/instance/security-updates")
  await settledPage(page)
  const host = page.getByRole("region", { name: "Server packages" })
  const auto = host.getByRole("switch", { name: "Install security updates automatically" })
  const docker = host.getByRole("switch", { name: "Include Docker and containerd" })
  await expect(auto).not.toBeChecked()
  await expect(docker).toBeDisabled()
  await auto.click()
  await expect(docker).toBeEnabled()
  await host.getByRole("button", { name: "Save" }).click()
  await expect(host.getByText("Saved", { exact: true })).toBeVisible()

  const scanning = page.getByRole("region", { name: "Image scanning" })
  await expect(scanning.getByRole("switch", { name: "Scan deployed images" })).toBeChecked()
  const interval = scanning.getByLabel("Scan again every")
  await expect(scanning.getByRole("button", { name: "Save" })).toHaveCount(0)
  await interval.fill("12")
  await interval.press("Tab")
  await scanning.getByRole("button", { name: "Save" }).click()
  await review(page, "settings-security-updates", shots)

  await page.reload()
  await settledPage(page)
  await expect(page.getByRole("region", { name: "Server packages" }).getByRole("switch", { name: "Install security updates automatically" })).toBeChecked()
  await expect(page.getByRole("region", { name: "Image scanning" }).getByLabel("Scan again every")).toHaveValue("12")
  // The server now inherits "on" from the instance.
  await page.goto(`/servers/${serverId}/updates`)
  await settledPage(page)
  await expect(page.getByRole("region", { name: "Automatic security updates" })).toContainText("On (default for all servers)")
})

test("a resource's Security tab lists counts, fixable findings and the fix action", async ({ page }) => {
  await page.goto(`/resources/${resourceId}/security`)
  await settledPage(page)
  const counts = page.getByRole("definition").filter({ hasText: "fixable" })
  await expect(counts.first()).toBeVisible()
  const critical = page.locator('[data-severity="critical"]')
  await expect(critical).toContainText("2")
  await expect(critical).toContainText("1 fixable")
  const findings = page.getByRole("table", { name: "Findings" })
  // Fixable first: the critical without a fix is hidden until "All".
  await expect(findings.getByRole("row").filter({ hasText: "CVE-2024-37371" })).toContainText("1.20.1-2+deb12u2")
  await expect(findings.getByRole("row").filter({ hasText: "CVE-2023-45853" })).toHaveCount(0)
  await page.getByRole("radio", { name: "All" }).click()
  await expect(findings.getByRole("row").filter({ hasText: "CVE-2023-45853" })).toContainText("No fix yet")
  await expect(findings.getByRole("row").filter({ hasText: "GHSA-r9hx-vwmv-q579" })).toContainText("setuptools")
  await expect(page.getByText(/23 others aren’t/)).toBeVisible()
  await review(page, "resource-security", shots)

  // An image source picks up fixes with a deploy that resolves its tag again.
  await page.getByRole("button", { name: "Redeploy the latest image…" }).click()
  const dialog = page.getByRole("alertdialog", { name: "Redeploy the latest image?" })
  await expect(dialog).toContainText("looked up again")
  await dialog.getByRole("button", { name: "Cancel" }).click()

  // A rescan is queued for the resource's server. There is no agent here (no scanner capability; the server may
  // also have gone offline), so the scan ends as unavailable at once: a soft state that keeps the last results.
  await page.getByRole("button", { name: "Scan again" }).click()
  const unavailable = page.getByText("The scanner needs a newer Kubeify agent on the server").or(page.getByText("Scanning isn’t available on this server right now"))
  await expect(unavailable.or(page.getByRole("button", { name: "Scan again" }).and(page.locator("[aria-busy=true]"))).first()).toBeVisible()
  await expect(unavailable.first()).toBeVisible({ timeout: 30_000 })
  await expect(page.getByText(/The server is offline|needs a newer Kubeify agent on this server/)).toBeVisible()
  await expect(page.locator('[data-severity="critical"]')).toContainText("1 fixable")
})

test("the canvas tile carries a badge for fixable critical and high vulnerabilities", async ({ page }) => {
  await canvas(page)
  const tile = page.locator(`[data-node-id="${resourceId}"]`).first()
  await expect(tile.locator("[data-vulnerabilities]")).toContainText("3 fixable vulnerabilities")
  await expect(tile.locator("[data-vulnerabilities]")).toContainText("1 critical")
  await review(page, "canvas-vulnerability-badge", shots)
})

test("needs attention: the Overview lists both, and the Security and Updates tabs carry the dot (n73)", async ({ page }) => {
  await page.goto("/overview")
  await settledPage(page)
  const list = page.locator("[data-attention-list]")
  const vulnerable = list.getByRole("link", { name: /3 fixable vulnerabilities in pyapi/ })
  await expect(vulnerable).toHaveAttribute("href", `/resources/${resourceId}/security`)
  // A fixable critical one among them: a problem.
  await expect(vulnerable).toHaveAttribute("data-tone", "danger")
  await expect(vulnerable).toContainText("worst is critical")
  const viewAll = page.getByRole("region", { name: "Needs attention" }).getByRole("button", { name: /^View all \d+$/ })
  let scope = list
  if (await viewAll.isVisible()) {
    await viewAll.click()
    scope = page.getByRole("dialog", { name: "Needs attention" })
  }
  const pending = scope.getByRole("link", { name: new RegExp(`3 security updates on ${serverName}`) })
  await expect(pending).toHaveAttribute("href", `/servers/${serverId}/updates`)
  await expect(pending).toHaveAttribute("data-tone", "warning")

  await scope.getByRole("link", { name: /3 fixable vulnerabilities in pyapi/ }).click()
  await expect(page).toHaveURL(new RegExp(`/resources/${resourceId}/security$`))
  await settledPage(page)
  const tabs = page.getByRole("tablist", { name: "pyapi" })
  await expect(tabs.getByRole("tab", { name: /^Security/ })).toHaveAccessibleName(/needs attention/)
  await expect(tabs.getByRole("tab", { name: /^Troubleshoot/ })).not.toHaveAccessibleName(/needs attention/)
  await expect(tabs.getByRole("tab", { name: /^Security/ }).locator("[data-attention-dot]")).toHaveAttribute("data-tone", "danger")

  // The canvas panel's tabs link into the canvas but carry the same dot.
  await page.goto(`/projects/${projectId}?environment=production&resource=pyapi&tab=security`)
  await settledPage(page)
  const panelTabs = page.getByRole("tablist", { name: "pyapi sections" })
  await expect(panelTabs.getByRole("tab", { name: /^Security/ })).toHaveAccessibleName(/needs attention/)
  await expect(panelTabs.getByRole("tab", { name: /^Domains/ })).not.toHaveAccessibleName(/needs attention/)

  await page.goto(`/servers/${serverId}/updates`)
  await settledPage(page)
  const serverTabs = page.getByRole("tablist", { name: serverName })
  await expect(serverTabs.getByRole("tab", { name: /^Updates/ })).toHaveAccessibleName(/needs attention/)
  await expect(serverTabs.getByRole("tab", { name: /^Terminal/ })).not.toHaveAccessibleName(/needs attention/)
})
