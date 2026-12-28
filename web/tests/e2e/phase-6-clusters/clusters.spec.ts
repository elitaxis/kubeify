import { randomUUID } from "node:crypto"
import { mkdirSync } from "node:fs"
import path from "node:path"
import { expect, test } from "@playwright/test"
import { sql, unique } from "../support/backend"
import { review, settledPage } from "../support/ui"

// The Clusters view under Servers (Phase 6, clusters half). The suite's API has no agents and no
// Kubernetes cluster, so a provisioned k3s cluster with three nodes is seeded in the database (no
// credentials: the health monitor leaves it alone). Everything the pages read comes from the real API;
// import refusals and the node and upgrade endpoints' errors come from the real server. The Rust
// integration test (`crates/server/tests/clusters.rs`) covers the same endpoints against a real k3s.
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-6")}/`
mkdirSync(shots, { recursive: true })
const clusterId = randomUUID()
const clusterName = unique("edge").toLowerCase().replace(/[^a-z0-9-]/g, "-").slice(0, 30)

const conditions = (extra: Record<string, string> = {}) =>
  JSON.stringify([
    { type: "Ready", status: extra.ready ?? "True", reason: "KubeletReady", message: "" },
    { type: "MemoryPressure", status: extra.memory ?? "False", reason: "", message: "" },
    { type: "DiskPressure", status: "False", reason: "", message: "" },
  ])

test.beforeAll(async () => {
  sql(
    `INSERT INTO clusters (id, name, kind, status, k3s_version, kubernetes_version, api_url, load_balancer, addons_state, capabilities, last_checked_at)
     VALUES ('${clusterId}', '${clusterName}', 'k3s', 'degraded', 'v1.35.10+k3s1', 'v1.35.10+k3s1', 'https://10.213.128.1:6443', 'servicelb', 'installed',
             '{"nodes:list": true, "ingress_address": "203.0.113.10"}'::jsonb, now())`,
  )
  const nodes: [string, string, string, string, boolean][] = [
    ["cp-1", "server", "10.213.128.1", conditions(), false],
    ["worker-1", "agent", "10.213.128.2", conditions({ ready: "False", memory: "True" }), false],
    ["worker-2", "agent", "10.213.128.3", conditions(), true],
  ]
  for (const [name, role, ip, conds, cordoned] of nodes) {
    sql(
      `INSERT INTO cluster_nodes (id, cluster_id, name, role, state, unschedulable, kubelet_version, internal_ip, conditions, capacity, observed_at, ingress)
       VALUES ('${randomUUID()}', '${clusterId}', '${name}', '${role}', 'active', ${cordoned}, 'v1.35.10+k3s1', '${ip}', '${conds}'::jsonb,
               '{"cpu": "4", "memory": "8048832Ki"}'::jsonb, now(), ${role === "agent"})`,
    )
  }
  sql(`INSERT INTO cluster_events (cluster_id, node, level, message) VALUES ('${clusterId}', 'worker-1', 'warning', 'Cluster is degraded: worker-1 under memory pressure')`)
  sql(`INSERT INTO cluster_events (cluster_id, level, message) VALUES ('${clusterId}', 'info', 'provision finished')`)
})

test.afterAll(() => {
  sql(`DELETE FROM clusters WHERE id = '${clusterId}'`)
})

test("Servers lists clusters with their status, one click from each", async ({ page }) => {
  await page.goto("/servers")
  await settledPage(page)
  const table = page.getByRole("table", { name: "Clusters" })
  await expect(table).toBeVisible()
  const row = table.getByRole("row").filter({ hasText: clusterName })
  await expect(row).toContainText("Created by Kubeify (k3s)")
  await expect(row).toContainText("Degraded, 2 of 3 servers ready")
  await expect(page.getByRole("button", { name: "Import cluster" })).toBeVisible()
  await expect(page.getByRole("button", { name: "Create cluster" })).toBeVisible()
  // Clusters live under Servers.
  const nav = page.getByRole("navigation", { name: "Main" })
  await expect(nav.getByRole("link", { name: "Clusters" })).toHaveCount(0)
  await review(page, "servers-with-clusters", shots)
  await row.getByRole("link").first().click()
  await expect(page.getByRole("heading", { level: 1, name: clusterName })).toBeVisible()
})

test("the cluster page shows nodes in plain language, versions and Kubeify's components", async ({ page }) => {
  await page.goto(`/servers/clusters/${clusterId}`)
  await settledPage(page)
  const nodes = page.getByRole("table", { name: "Servers in this cluster" })
  await expect(nodes.getByRole("row").filter({ hasText: "cp-1" })).toContainText("Ready")
  await expect(nodes.getByRole("row").filter({ hasText: "worker-1" })).toContainText("Not ready, low on memory")
  await expect(nodes.getByRole("row").filter({ hasText: "worker-2" })).toContainText("Ready, new apps paused")
  await expect(nodes.getByRole("row").filter({ hasText: "cp-1" })).toContainText("Manager")
  await expect(page.getByText("Kubeify’s web router is installed")).toBeVisible()
  await expect(page.getByText("203.0.113.10")).toBeVisible()
  await expect(page.getByText("Cluster is degraded: worker-1 under memory pressure")).toBeVisible()
  await expect(page.getByText("Setup finished", { exact: true })).toBeVisible()
  await review(page, "cluster", shots)
})

test("node actions confirm first; errors from the cluster are shown, not swallowed", async ({ page }) => {
  await page.goto(`/servers/clusters/${clusterId}`)
  await settledPage(page)
  await page.getByRole("button", { name: "Actions for worker-1" }).click()
  await expect(page.getByRole("menuitem", { name: "Pause new apps" })).toBeVisible()
  await page.getByRole("menuitem", { name: "Move apps off…" }).click()
  const drain = page.getByRole("dialog", { name: "Move apps off worker-1" })
  await expect(drain).toBeVisible()
  // The seeded cluster has no credentials: the real API refuses the plan.
  await expect(drain.getByText("Couldn’t check what runs on this server")).toBeVisible()
  await expect(drain.getByRole("button", { name: "Move apps off", exact: true })).toBeDisabled()
  await drain.getByRole("button", { name: "Cancel" }).click()

  await page.getByRole("button", { name: "Actions for worker-2" }).click()
  await page.getByRole("menuitem", { name: "Remove from cluster…" }).click()
  const remove = page.getByRole("alertdialog")
  await expect(remove).toContainText("worker-2")
  await expect(remove.getByRole("button", { name: "Remove server" })).toBeDisabled()
  await review(page, "cluster-remove-node", shots)
  await remove.getByRole("button", { name: "Cancel" }).click()
})

test("the upgrade flow previews the plan before anything starts", async ({ page }) => {
  await page.goto(`/servers/clusters/${clusterId}`)
  await settledPage(page)
  await page.getByRole("button", { name: "Upgrade…" }).click()
  const dialog = page.getByRole("dialog", { name: "Upgrade k3s" })
  await expect(dialog).toContainText("Now v1.35.10+k3s1")
  await dialog.getByRole("combobox").click()
  await page.getByRole("option", { name: "v1.36.6+k3s1" }).click()
  // No credentials in the seeded cluster: the planner's refusal is shown, nothing is queued.
  await expect(dialog.getByText("This upgrade isn’t possible now")).toBeVisible()
  await expect(dialog.getByRole("button", { name: "Review upgrade" })).toBeDisabled()
  await review(page, "cluster-upgrade", shots)
  await dialog.getByRole("button", { name: "Cancel" }).click()
})

test("import refuses kubeconfigs that run programs, and says which field", async ({ page }) => {
  await page.goto("/servers")
  await settledPage(page)
  await page.getByRole("button", { name: "Import cluster" }).click()
  const dialog = page.getByRole("dialog", { name: "Import a cluster" })
  await dialog.getByLabel("Name").fill("imported")
  await dialog.getByLabel("Kubeconfig").fill(
    [
      "apiVersion: v1",
      "kind: Config",
      "current-context: c",
      "clusters:",
      "- name: k",
      "  cluster:",
      "    server: https://10.0.0.5:6443",
      "contexts:",
      "- name: c",
      "  context:",
      "    cluster: k",
      "    user: u",
      "users:",
      "- name: u",
      "  user:",
      "    exec:",
      "      command: /bin/sh",
    ].join("\n"),
  )
  await review(page, "cluster-import", shots)
  await dialog.getByRole("button", { name: "Import" }).click()
  await expect(dialog.getByText(/runs a program to get credentials/)).toBeVisible()
  await dialog.getByRole("button", { name: "Cancel" }).click()
})

test("create cluster says what it installs before anything is submitted", async ({ page }) => {
  await page.goto("/servers")
  await settledPage(page)
  await page.getByRole("button", { name: "Create cluster" }).click()
  const dialog = page.getByRole("dialog", { name: "Create a k3s cluster" })
  await expect(dialog.getByText(/Kubeify installs k3s/)).toBeVisible()
  await expect(dialog.getByRole("button", { name: "Create cluster" })).toBeDisabled()
  await review(page, "cluster-create", shots)
  await dialog.getByRole("button", { name: "Cancel" }).click()
})
