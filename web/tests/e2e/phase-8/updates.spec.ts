import { mkdirSync, readFileSync } from "node:fs"
import path from "node:path"
import { randomUUID } from "node:crypto"
import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { review, settledPage } from "../support/ui"

// The server Updates tab (Phase 8) against the real API. The suite has no agent: a detection report
// and an update history are seeded in the database (what an agent would have reported), plans, runs,
// windows and cancellation go through the real API, and the two endpoints that must ask a live agent
// (disk usage, the prune plan and its execution) are answered at the network layer. The Rust test
// `crates/server/tests/hostmaint.rs` covers the same flows end to end with an agent and real Docker.
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-8")}/`
mkdirSync(shots, { recursive: true })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("e2e-p8-host")
const runOk = randomUUID()
const runBack = randomUUID()

const release = JSON.parse(readFileSync(path.resolve(import.meta.dirname, "../../../../deploy/release/release.json"), "utf8")) as {
  dependencies: { traefik: { repository: string; tag: string; digest: string } }
}
const traefik = release.dependencies.traefik
const report = {
  package_manager: "apt",
  packages: [
    { name: "base-files", current: "13.8", candidate: "13.8+deb13u2", origin: "stable", security: false, advisories: [] },
    { name: "docker-ce", current: "5:29.0.0-1~debian.13~trixie", candidate: "5:29.1.3-1~debian.13~trixie", origin: "trixie", security: false, advisories: [] },
    { name: "docker-ce-cli", current: "5:29.0.0-1~debian.13~trixie", candidate: "5:29.1.3-1~debian.13~trixie", origin: "trixie", security: false, advisories: [] },
    { name: "libssl3t64", current: "3.5.1-1", candidate: "3.5.1-1+deb13u1", origin: "stable-security,trixie-security", security: true, advisories: [] },
    { name: "linux-image-amd64", current: "6.12.38-1", candidate: "6.12.48-1", origin: "trixie-security", security: true, advisories: [] },
    { name: "openssh-server", current: "1:10.0p1-7", candidate: "1:10.0p1-7+deb13u1", origin: "trixie-security", security: true, advisories: [] },
  ],
  installed: {
    "docker-ce": "5:29.0.0-1~debian.13~trixie",
    "containerd.io": "2.1.5-1~debian.13~trixie",
    "wireguard-tools": "1.0.20210914-1.1",
  },
  running_kernel: "6.12.38+deb13-amd64",
  newest_kernel: "6.12.38+deb13-amd64",
  reboot_required: true,
  reboot_reasons: ["updated packages need a reboot: libc6, systemd"],
  k3s_version: "",
  edge_image: "mirror.gcr.io/library/traefik:v3.5@sha256:16acb89c6db341182970d6fdafece31303b0a380a8ed7aa51682e225229bf1d2",
  edge_repo_digests: ["mirror.gcr.io/library/traefik@sha256:16acb89c6db341182970d6fdafece31303b0a380a8ed7aa51682e225229bf1d2"],
  control_plane_traefik_image: `${traefik.repository}@${traefik.digest}`,
  warnings: ["APT kept back 1 update including libc6 (security). Check package holds, phased rollouts and dependency conflicts on the server."],
  os_id: "debian",
}

const steps = (state: string, detail: string) =>
  JSON.stringify([
    { key: "baseline", title: "Record the current health", state: "succeeded", detail: "Docker running, edge serving, 2 healthy workload(s)", data: null },
    { key: state === "succeeded" ? "os" : "docker", title: state === "succeeded" ? "Update OS packages" : "Update Docker Engine", state, detail, data: null },
  ])

async function open(page: Page) {
  await page.goto(`/servers/${serverId}/updates`)
  await settledPage(page)
}

// The agent-only endpoints, answered as a connected agent would.
async function withAgent(page: Page) {
  await page.route(`**/api/v1/servers/${serverId}`, async (route) => {
    const response = await route.fetch()
    const body = await response.json()
    await route.fulfill({ response, json: { ...body, connected_since: new Date().toISOString() } })
  })
  await page.route(`**/api/v1/servers/${serverId}/disk`, (route) =>
    route.fulfill({
      json: {
        disk_total_bytes: 85_899_345_920,
        disk_available_bytes: 6_442_450_944,
        disk_low_percent: 10,
        low: true,
        docker: { images_bytes: 14_495_514_624, containers_bytes: 412_090_368, volumes_bytes: 5_368_709_120, build_cache_bytes: 3_221_225_472, reclaimable_bytes: 9_663_676_416 },
      },
    }),
  )
}

const prunePlan = {
  id: randomUUID(),
  server_id: serverId,
  created_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 1_800_000).toISOString(),
  default_bytes: 4_294_967_296,
  usage: { images_bytes: 14_495_514_624, containers_bytes: 412_090_368, volumes_bytes: 5_368_709_120, build_cache_bytes: 3_221_225_472, reclaimable_bytes: 9_663_676_416 },
  candidates: [
    { kind: "image", id: "sha256:1a2b", name: "registry.larchwood.dev/shop/web@sha256:9f1c…", size: 1_073_741_824, kubeify: true, default_selected: true, reason: "an earlier Kubeify release no longer kept for rollback" },
    { kind: "image", id: "sha256:3c4d", name: "ghcr.io/acme/debug-tools:2", size: 734_003_200, kubeify: false, default_selected: false, reason: "not used by any container; Kubeify did not pull it" },
    { kind: "container", id: "c0ffee", name: "kubeify-hook-web-31", size: 4096, kubeify: true, default_selected: true, reason: "a finished Kubeify hook container" },
    { kind: "volume", id: "scratch-data", name: "scratch-data", size: 2_147_483_648, kubeify: false, default_selected: false, reason: "not mounted by any container; Kubeify did not create it" },
    { kind: "build_cache", id: "build-cache", name: "42 unused build cache entries", size: 3_221_225_472, kubeify: false, default_selected: true, reason: "the Engine's build cache entries no build is using" },
  ],
  protected: [
    { kind: "image", id: "sha256:5e6f", name: "registry.larchwood.dev/shop/web@sha256:44aa…", size: 1_073_741_824, reason: "a retained release or rollback target uses it" },
    { kind: "volume", id: "kubeify-db-orders", name: "kubeify-db-orders", size: 5_368_709_120, reason: "data of a resource that still exists (delete the resource to free it)" },
  ],
}

test.beforeAll(async () => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, agent_version, os_id, os_version, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '0.1.0', 'debian', '13', '{"docker": {"state": "running", "version": "29.0.0"}, "memory_total_bytes": 8589934592}'::jsonb, now())`,
  )
  sql(`INSERT INTO host_update_scans (server_id, scanned_at, report) VALUES ('${serverId}', now() - interval '12 minutes', $j$${JSON.stringify(report)}$j$::jsonb)`)
  const items = (component: string, label: string, pkgs: [string, string, string][]) =>
    JSON.stringify([{ component, label, packages: pkgs.map(([name, from, to]) => ({ name, from, to })), from: null, to: null }])
  sql(
    `INSERT INTO host_update_runs (id, server_id, group_key, kind, items, timing, state, steps, log, reboot_required, created_at, started_at, finished_at)
     VALUES ('${runOk}', '${serverId}', 'pool', 'update', $j$${items("os", "OS packages", [["curl", "8.14.1-2", "8.14.1-2+deb13u1"]])}$j$::jsonb, 'now', 'succeeded',
             $j$${steps("succeeded", "curl 8.14.1-2 → 8.14.1-2+deb13u1")}$j$::jsonb,
             $j$2026-12-02T03:00:04Z OS packages: starting
$ apt-get -q install -y --only-upgrade curl=8.14.1-2+deb13u1
Setting up curl (8.14.1-2+deb13u1) ...
2026-12-02T03:00:31Z OS packages: curl 8.14.1-2 → 8.14.1-2+deb13u1
$j$, false, now() - interval '2 days', now() - interval '2 days', now() - interval '2 days' + interval '40 seconds')`,
  )
  sql(
    `INSERT INTO host_update_runs (id, server_id, group_key, kind, items, timing, state, steps, log, error_code, error_message, created_at, started_at, finished_at)
     VALUES ('${runBack}', '${serverId}', 'pool', 'update', $j$${items("docker", "Docker Engine", [["docker-ce", "5:28.5.1-1~debian.13~trixie", "5:29.0.0-1~debian.13~trixie"]])}$j$::jsonb, 'window', 'rolled_back',
             $j$${steps("rolled_back", "shop-web is exited; the previous versions were restored")}$j$::jsonb,
             $j$2026-11-29T02:00:02Z Docker Engine: starting
stopping shop-web-1
stopping shop-db-1
$ apt-get -q install -y --only-upgrade docker-ce=5:29.0.0-1~debian.13~trixie
starting shop-db-1
starting shop-web-1
2026-11-29T02:03:40Z Docker Engine: verification failed (shop-web is exited); restoring the previous versions
2026-11-29T02:05:12Z Docker Engine: rolled back: shop-web is exited; the previous versions were restored
$j$, 'update_rolled_back', 'Docker Engine: shop-web is exited; the previous versions were restored', now() - interval '5 days', now() - interval '5 days', now() - interval '5 days' + interval '5 minutes')`,
  )
  // Two resources on the server, so the Docker update and reboot plans list a real stop order.
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: unique("shop"), environments: ["production"] })
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${created.project.id}`)
  const production = detail.environments.find((env) => env.slug === "production")!.id
  for (const name of ["web", "worker"]) {
    await owner.send("POST", `/environments/${production}/resources`, {
      kind: "app",
      name,
      placement: { server_id: serverId },
      spec: { source: { type: "image", image: "mirror.gcr.io/library/nginx:1.29-alpine" }, ports: [{ container_port: 80 }] },
    })
  }
  await owner.dispose()
})

test.afterAll(() => {
  sql(`DELETE FROM host_update_runs WHERE server_id = '${serverId}'`)
})

test("Updates lists items with current and available versions, security quietly, and the pending restart", async ({ page }) => {
  await withAgent(page)
  await open(page)
  const table = page.getByRole("table", { name: `Updates for ${serverName}` })
  await expect(table).toBeVisible()
  const os = table.getByRole("row").filter({ hasText: "Operating system packages" })
  await expect(os).toContainText("3 packages")
  await expect(os).toContainText("2 security fixes")
  // The package manager's warnings and what the restart is for sit under Details.
  await page.getByText("Details", { exact: true }).click()
  await expect(page.getByText(/APT kept back 1 update including libc6/)).toBeVisible()
  await expect(page.getByText(/Updated packages need a reboot: libc6, systemd/)).toBeVisible()
  const docker = table.getByRole("row").filter({ hasText: /^Docker/ })
  await expect(docker).toContainText("5:29.0.0-1~debian.13~trixie")
  await expect(docker).toContainText("5:29.1.3-1~debian.13~trixie")
  await expect(docker.getByRole("link", { name: /What’s new/ })).toHaveAttribute("href", "https://docs.docker.com/engine/release-notes/29/")
  await expect(table.getByRole("row").filter({ hasText: "containerd" })).toContainText("Up to date")
  await expect(table.getByRole("row").filter({ hasText: "Kernel" })).toContainText("6.12.48-1")
  await expect(table.getByRole("row").filter({ hasText: "WireGuard tools" })).toContainText("Up to date")
  await expect(page.getByText("A restart is needed to finish.")).toBeVisible()
  await expect(page.getByText("Kubeify never restarts a server by itself.")).toBeVisible()
  await review(page, "server-updates", shots)
})

test("a stale Traefik edge offers the pinned upgrade separately from the installer proxy", async ({ page }) => {
  await open(page)
  const table = page.getByRole("table", { name: `Updates for ${serverName}` })
  const edge = table.getByRole("row").filter({ hasText: "v3.5 (16acb89c6db3)" })
  await expect(edge).toContainText(`${traefik.tag} (${traefik.digest.slice(7, 19)})`)
  await expect(edge.getByRole("link", { name: /What’s new/ })).toHaveAttribute("href", `https://github.com/traefik/traefik/releases/tag/${traefik.tag}`)
  const control = table.getByRole("row").filter({ hasText: "Main Kubeify web router" })
  await expect(control).toContainText("Settings → Updates")
  await expect(control.getByRole("button", { name: /Update…/ })).toHaveCount(0)
  await edge.getByRole("button", { name: "Update… web router" }).click()
  const dialog = page.getByRole("dialog", { name: "Update web router" })
  await expect(dialog.getByRole("list", { name: "What changes, in order" })).toContainText(`traefik:${traefik.tag}@${traefik.digest}`)
  await expect(dialog.getByRole("button", { name: "Update now" })).toBeEnabled()
})

test("APT security fixes can be reviewed without selecting ordinary upgrades", async ({ page }) => {
  await open(page)
  await page.getByRole("button", { name: "Update… operating system packages" }).click()
  const dialog = page.getByRole("dialog", { name: "Update operating system packages" })
  await expect(dialog.getByRole("group", { name: "Operating system packages (apt)" })).toBeVisible()
  await dialog.getByRole("button", { name: "Select security fixes only" }).click()
  await expect(dialog.getByRole("checkbox", { name: "base-files" })).not.toBeChecked()
  await expect(dialog.getByRole("checkbox", { name: "libssl3t64" })).toBeChecked()
  await expect(dialog.getByRole("checkbox", { name: "openssh-server" })).toBeChecked()
  await expect(dialog.getByRole("list", { name: "What changes, in order" })).toContainText("2 packages")
  await expect(dialog.getByRole("button", { name: "Update now" })).toBeEnabled()
})

test("a Docker update shows the plan and needs the server's name typed", async ({ page }) => {
  await open(page)
  await page.getByRole("button", { name: "Update… Docker" }).click()
  const dialog = page.getByRole("dialog", { name: "Update Docker" })
  await expect(dialog.getByRole("list", { name: "What changes, in order" })).toContainText("Docker")
  const order = dialog.getByRole("list", { name: "Apps and databases that stop" })
  await expect(order).toContainText("web")
  await expect(order).toContainText("worker")
  await expect(dialog).toContainText("There is no other server to move them to")
  // No maintenance window yet: scheduling is not offered.
  await expect(dialog.getByRole("radio", { name: "In the maintenance window" })).toBeDisabled()
  const submit = dialog.getByRole("button", { name: "Update now" })
  await expect(submit).toBeDisabled()
  await dialog.getByLabel(`Type ${serverName} to confirm`).fill("wrong")
  await expect(submit).toBeDisabled()
  await dialog.getByLabel(`Type ${serverName} to confirm`).fill(serverName)
  await expect(submit).toBeEnabled()
  await review(page, "server-update-dialog", shots)
  await dialog.getByRole("button", { name: "Cancel" }).click()
})

test("a window is added, an update is scheduled into it and cancelled", async ({ page }) => {
  await open(page)
  await page.getByRole("button", { name: "Add window" }).click()
  const add = page.getByRole("dialog", { name: "Add maintenance window" })
  // A day three days from today in Berlin, so the window is never open while the test runs (an open
  // window starts the update instead of scheduling it). The dialog starts with Sun checked.
  const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
  const today = new Intl.DateTimeFormat("en-US", { weekday: "short", timeZone: "Europe/Berlin" }).format(new Date())
  const day = days[(days.indexOf(today) + 3) % 7]
  if (day !== "Sun") {
    await add.getByRole("checkbox", { name: day }).click()
    await add.getByRole("checkbox", { name: "Sun" }).click()
  }
  await add.getByLabel("Starts at").fill("03:30")
  await add.getByLabel("Time zone").fill("Europe/Berlin")
  await review(page, "maintenance-window-dialog", shots)
  await add.getByRole("button", { name: "Add window" }).click()
  const windows = page.getByRole("table", { name: "Maintenance windows" })
  await expect(windows).toContainText(`${day} 03:30 for 2 h (Europe/Berlin)`)

  await page.getByRole("button", { name: "Update all…" }).click()
  const dialog = page.getByRole("dialog", { name: "Update all" })
  await expect(dialog.getByRole("checkbox", { name: "libssl3t64" })).toBeChecked()
  await dialog.getByRole("radio", { name: "In the maintenance window" }).click()
  await dialog.getByLabel(`Type ${serverName} to confirm`).fill(serverName)
  await dialog.getByRole("button", { name: "Schedule" }).click()
  const waiting = page.getByRole("status").filter({ hasText: "waiting for the maintenance window" })
  await expect(waiting).toBeVisible()
  await expect(waiting).toContainText("Starts")
  await review(page, "server-update-scheduled", shots)
  await page.getByRole("button", { name: "Cancel…" }).click()
  await page.getByRole("alertdialog").getByRole("button", { name: "Cancel run" }).click()
  await expect(waiting).toHaveCount(0)
  await expect(page.getByRole("table", { name: "Update and restart history" })).toContainText("Cancelled")
})

test("history opens a run with its steps and log", async ({ page }) => {
  await open(page)
  const history = page.getByRole("table", { name: "Update and restart history" })
  const rolledBack = history.getByRole("row").filter({ hasText: "Rolled back" })
  await expect(rolledBack).toContainText("Docker Engine")
  await rolledBack.getByRole("button").first().click()
  const panel = page.getByRole("dialog")
  await expect(panel.getByRole("list", { name: "Steps" })).toContainText("Update Docker Engine")
  await expect(panel).toContainText("the previous versions were restored")
  await expect(panel.getByText("restoring the previous versions").first()).toBeVisible()
  await review(page, "server-update-run", shots)
})

test("a restart is only possible with the server's name typed", async ({ page }) => {
  await open(page)
  await page.getByRole("button", { name: "Restart…" }).click()
  const confirm = page.getByRole("alertdialog")
  await expect(confirm).toContainText("Stops web, worker first")
  const go = confirm.getByRole("button", { name: "Restart now" })
  await expect(go).toBeDisabled()
  await review(page, "server-reboot", shots)
  await confirm.getByRole("button", { name: "Cancel" }).click()
})

test("disk usage and the prune plan: exact list, nothing foreign pre-selected, volumes need their own phrase", async ({ page }) => {
  await withAgent(page)
  let executed: Record<string, unknown> | null = null
  await page.route(`**/api/v1/servers/${serverId}/docker/prune/plan`, (route) => route.fulfill({ json: prunePlan }))
  await page.route(`**/api/v1/servers/${serverId}/docker/prune`, async (route) => {
    executed = route.request().postDataJSON() as Record<string, unknown>
    await route.fulfill({ json: { removed: [{ kind: "image", id: "sha256:1a2b", size: 1_073_741_824, reason: "" }], skipped: [], reclaimed_bytes: 1_073_741_824 } })
  })
  await open(page)
  await expect(page.getByText("Low on disk space")).toBeVisible()
  await page.getByRole("button", { name: "Free up disk space…" }).click()
  const dialog = page.getByRole("dialog", { name: "Free up disk space" })
  await expect(dialog.getByRole("checkbox", { name: "registry.larchwood.dev/shop/web@sha256:9f1c…" })).toBeChecked()
  await expect(dialog.getByRole("checkbox", { name: "ghcr.io/acme/debug-tools:2" })).not.toBeChecked()
  await expect(dialog.getByRole("checkbox", { name: "scratch-data" })).not.toBeChecked()
  await dialog.getByText("Kept on purpose (2)").click()
  await expect(dialog).toContainText("a retained release or rollback target uses it")
  await dialog.getByRole("checkbox", { name: "scratch-data" }).click()
  await dialog.getByLabel(`Type ${serverName} to confirm`).fill(serverName)
  const submit = dialog.getByRole("button", { name: /^Delete / })
  await expect(submit).toBeDisabled()
  await dialog.getByLabel("Type delete 1 volume to delete the volumes").fill("delete 1 volume")
  await expect(submit).toBeEnabled()
  await review(page, "server-prune", shots)
  await submit.click()
  await expect.poll(() => executed).not.toBeNull()
  expect(executed).toMatchObject({ plan_id: prunePlan.id, volumes: ["scratch-data"], confirm: serverName, confirm_volumes: "delete 1 volume" })
  expect((executed as unknown as { ids: string[] }).ids.sort()).toEqual(["build-cache", "c0ffee", "sha256:1a2b"])
})
