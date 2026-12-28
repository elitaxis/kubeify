import { randomUUID } from "node:crypto"
import { mkdirSync } from "node:fs"
import path from "node:path"
import { expect, test, type Page, type Route } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, sql, unique } from "../support/backend"
import { review, settledPage } from "../support/ui"

// Kubernetes-mode resource screens (Phase 6, workloads). The suite's API has no cluster, so the resource is
// real (project, environment, resource and its spec go through the API, and saving Kubernetes settings is
// validated by the real server), while the read-only cluster endpoints (`/resources/{id}/kubernetes…`) are
// answered with sample data shaped exactly like the API's. The Rust integration test
// (`crates/server/tests/k8s_workloads.rs`) covers those endpoints against a real k3s cluster.
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-6")}/`
mkdirSync(shots, { recursive: true })
const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const serverId = randomUUID()
const serverName = unique("e2e-p6-host")
const releaseId = "01938a2e-0000-7000-8000-00000000c0de"
let webId = ""
const namespace = "storefront-production-c0ffee"

test.beforeAll(async () => {
  sql(
    `INSERT INTO servers (id, name, status, hostname, facts, last_seen_at) VALUES ('${serverId}', '${serverName}', 'online', '${serverName}', '{"docker": {"state": "running"}, "memory_total_bytes": 8589934592}'::jsonb, now())`,
  )
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const created = await owner.send<{ project: { id: string } }>("POST", `/orgs/${org.id}/projects`, { name: unique("storefront"), environments: ["production"] })
  const detail = await owner.get<{ environments: { id: string; slug: string }[] }>(`/projects/${created.project.id}`)
  const production = detail.environments.find((env) => env.slug === "production")!.id
  const web = await owner.send<{ id: string }>("POST", `/environments/${production}/resources`, {
    name: "Web",
    slug: unique("web"),
    kind: "app",
    placement: { server_id: serverId },
    spec: {
      source: { type: "image", image: "ghcr.io/acme/web:1.4" },
      ports: [{ container_port: 8080 }],
      replicas: 3,
      limits: { cpu_millicores: 500, memory_mb: 256 },
      volumes: [{ name: "data", path: "/data" }],
      health_check: { probe: { type: "http", port: 8080, path: "/healthz" } },
    },
  })
  webId = web.id
})

const pods = {
  summary: "2 of 3 ready — keeps crashing (exit code 1, restarted 4 times)",
  level: "error",
  items: [
    { name: "web-7c9f8d6b5-2kq8p", workload: "web", role: "app", release_id: releaseId, phase: "Running", ready: true, restarts: 0, node: "node-a", started_at: new Date(Date.now() - 3_600_000).toISOString(), state: "Running", level: "ok" },
    { name: "web-7c9f8d6b5-9xwz4", workload: "web", role: "app", release_id: releaseId, phase: "Running", ready: true, restarts: 0, node: "node-b", started_at: new Date(Date.now() - 3_500_000).toISOString(), state: "Running", level: "ok" },
    { name: "web-7c9f8d6b5-m4tt7", workload: "web", role: "app", release_id: releaseId, phase: "Running", ready: false, restarts: 4, node: "node-c", started_at: new Date(Date.now() - 600_000).toISOString(), state: "Keeps crashing (exit code 1, restarted 4 times)", level: "error" },
    { name: "web-c-1a2b3c4d-29411820-x7k2p", workload: "", role: "cron", release_id: releaseId, phase: "Succeeded", ready: false, restarts: 0, node: "node-a", started_at: new Date(Date.now() - 120_000).toISOString(), state: "Finished", level: "ok" },
  ],
}

function status() {
  return {
    mode: "kubernetes",
    cluster_id: "01938a2e-0000-7000-8000-0000000c1057",
    namespace,
    strategy: "rolling",
    active_color: null,
    release_id: releaseId,
    replicas: 3,
    stopped: false,
    drift_corrections: 1,
    last_drift_at: new Date(Date.now() - 7_200_000).toISOString(),
    applied_at: new Date(Date.now() - 60_000).toISOString(),
    last_error: null,
    status: { summary: pods.summary, level: "error", ready: 2, pods: 3, restarts: 4, node_pressure: { "node-c": ["memory"] }, warnings: [] },
    status_at: new Date().toISOString(),
  }
}

const events = {
  items: [
    { type: "Warning", reason: "BackOff", message: "Back-off restarting failed container app in pod web-7c9f8d6b5-m4tt7", object: "Pod/web-7c9f8d6b5-m4tt7", count: 4, at: new Date(Date.now() - 90_000).toISOString() },
    { type: "Normal", reason: "ScalingReplicaSet", message: "Scaled up replica set web-7c9f8d6b5 from 2 to 3", object: "Deployment/web", count: 1, at: new Date(Date.now() - 600_000).toISOString() },
  ],
}

const yamlOf = (kind: string, name: string, body: string) => `apiVersion: ${kind === "Deployment" ? "apps/v1" : "v1"}\nkind: ${kind}\nmetadata:\n  name: ${name}\n  namespace: ${namespace}\n${body}`

const manifests = () => ({
  namespace,
  objects: [
    { scope: "environment", kind: "Namespace", name: namespace, target: `Namespace/${namespace}`, yaml: `apiVersion: v1\nkind: Namespace\nmetadata:\n  labels:\n    pod-security.kubernetes.io/enforce: baseline\n  name: ${namespace}\n` },
    { scope: "resource", kind: "Deployment", name: "web", target: "Deployment/web", yaml: yamlOf("Deployment", "web", "spec:\n  replicas: 3\n  strategy:\n    rollingUpdate:\n      maxSurge: 25%\n      maxUnavailable: 0%\n") },
    { scope: "resource", kind: "Secret", name: "web-secret-env", target: "Secret/web-secret-env", yaml: yamlOf("Secret", "web-secret-env", "data:\n  DATABASE_PASSWORD: <redacted>\ntype: Opaque\n") },
  ],
})

async function mockCluster(page: Page) {
  await page.route(/\/api\/v1\/resources\/[^/]+\/kubernetes(\/.*)?(\?.*)?$/, async (route: Route) => {
    const url = new URL(route.request().url())
    const sub = url.pathname.replace(/^.*\/kubernetes/, "")
    const json = (body: unknown, status = 200) => route.fulfill({ status, contentType: status >= 400 ? "application/problem+json" : "application/json", body: JSON.stringify(body) })
    if (sub === "") return json(status())
    if (sub === "/pods") return json(pods)
    if (sub === "/events") return json(events)
    if (sub === "/manifests") return json(manifests())
    if (sub === "/storage-classes") return json({ items: [{ name: "local-path", provisioner: "rancher.io/local-path", default: true, allow_expansion: false }, { name: "longhorn", provisioner: "driver.longhorn.io", default: false, allow_expansion: true }] })
    if (sub === "/volumes") return json({ items: [{ name: "web-data", storage_class: "local-path", size: "1024Mi", phase: "Bound", access_modes: ["ReadWriteOnce"] }] })
    if (sub === "/overrides" && route.request().method() === "GET") return json({ patches: [], revision: 0, updated_at: null })
    if (sub === "/overrides/validate") {
      const body = route.request().postDataJSON() as { patches: { patch: unknown }[] }
      if (JSON.stringify(body).includes("privileged"))
        return json(
          {
            type: "https://kubeify.dev/problems/invalid-input",
            title: "Invalid input",
            status: 422,
            code: "invalid_input",
            detail: "invalid input",
            errors: [{ field: "patches/0/patch", code: "policy_violation", message: "privileged containers are blocked by the runtime policy (block_privileged: /spec/template/spec/containers/0/securityContext/privileged)" }],
          },
          422,
        )
      return json({ objects: [{ scope: "resource", kind: "Deployment", name: "web", target: "Deployment/web", yaml: yamlOf("Deployment", "web", "  annotations:\n    team: web\nspec:\n  replicas: 3\n") }], server_validated: true })
    }
    if (/^\/pods\/[^/]+\/actions$/.test(sub)) return route.fulfill({ status: 204 })
    if (/^\/pods\/[^/]+\/logs$/.test(sub)) return json({ lines: [`${new Date().toISOString()} starting web on :8080`, `${new Date().toISOString()} error: DATABASE_URL is not set`] })
    return json({ type: "about:blank", title: "Not found", status: 404, code: "not_found", detail: "not found" }, 404)
  })
  // The resource as a Kubernetes-mode resource: no server, a current release.
  await page.route(new RegExp(`/api/v1/resources/${webId}$`), async (route) => {
    if (route.request().method() !== "GET") return route.continue()
    const response = await route.fetch()
    const body = (await response.json()) as Record<string, unknown>
    await route.fulfill({ response, json: { ...body, server_id: null, current_deployment_id: releaseId, desired_state: "running", status: { summary: "running" } } })
  })
}

async function open(page: Page, url: string) {
  await mockCluster(page)
  await page.goto(url)
  await settledPage(page)
}

test("overview shows pods, the cluster and events instead of containers", async ({ page }) => {
  await open(page, `/resources/${webId}`)
  const podsRegion = page.getByRole("region", { name: "Copies", exact: true })
  await expect(podsRegion).toContainText("2 of 3 ready")
  const table = page.getByRole("table", { name: "Copies (pods)" })
  await expect(table.getByRole("row", { name: /m4tt7/ })).toContainText("Keeps crashing (exit code 1, restarted 4 times)")
  await expect(table.getByRole("row", { name: /x7k2p/ })).toContainText("scheduled job")
  await expect(page.getByRole("table", { name: "Copies", exact: true })).toHaveCount(0)
  const cluster = page.getByRole("region", { name: "Cluster", exact: true })
  await expect(cluster).toContainText(namespace)
  await expect(cluster).toContainText("Put back 1 time")
  await expect(cluster).toContainText("node-c: memory")
  await expect(page.getByRole("region", { name: "Events" })).toContainText("Back-off restarting failed container")

  // A pod's recent log (straight from the cluster), then a restart.
  await table.getByRole("button", { name: "Actions for web-7c9f8d6b5-m4tt7" }).click()
  await page.getByRole("menuitem", { name: "Recent log" }).click()
  const log = page.getByRole("dialog", { name: "Log of web-7c9f8d6b5-m4tt7" })
  await expect(log).toContainText("DATABASE_URL is not set")
  await log.getByRole("button", { name: "Close" }).click()
  await table.getByRole("button", { name: "Actions for web-7c9f8d6b5-m4tt7" }).click()
  const restart = page.waitForRequest((req) => req.url().endsWith("/kubernetes/pods/web-7c9f8d6b5-m4tt7/actions") && req.method() === "POST")
  await page.getByRole("menuitem", { name: "Restart this copy" }).click()
  expect((await restart).postDataJSON()).toEqual({ action: "restart" })
  await expect(page.getByText("Restarting web-7c9f8d6b5-m4tt7")).toBeVisible()
  await review(page, "k8s-overview", shots)
})

test("settings: rollout strategy, canary steps and autoscaling save through the real API", async ({ page }) => {
  await open(page, `/resources/${webId}/settings`)
  await expect(page.getByRole("region", { name: "Cluster", exact: true })).toContainText(namespace)
  const rollout = page.getByRole("region", { name: "Update strategy" })
  await rollout.getByRole("radio", { name: "Canary" }).click()
  await expect(rollout.getByRole("group", { name: "Canary steps" })).toBeVisible()
  await rollout.getByRole("button", { name: "Add step" }).click()
  await rollout.getByLabel("Roll back above this error rate").fill("5")
  await rollout.getByRole("button", { name: "Save" }).click()
  const owner = await Api.as(ownerStatePath, baseURL)
  type Saved = { spec: { kubernetes?: { rollout?: { type: string }; autoscaling?: { max_replicas: number } } } }
  await expect.poll(async () => (await owner.get<Saved>(`/resources/${webId}`)).spec.kubernetes?.rollout?.type).toBe("canary")
  const saved = await owner.get<{ spec: { kubernetes?: { rollout?: { type: string; steps?: unknown[]; max_error_rate_percent?: number } } } }>(`/resources/${webId}`)
  expect(saved.spec.kubernetes?.rollout?.type).toBe("canary")
  expect(saved.spec.kubernetes?.rollout?.steps).toHaveLength(3)
  expect(saved.spec.kubernetes?.rollout?.max_error_rate_percent).toBe(5)

  // Autoscaling needs the matching limit: the server says so next to the field when it's missing.
  const autoscaling = page.getByRole("region", { name: "Scale with load" })
  await autoscaling.getByRole("switch", { name: "Add and remove copies with load" }).click()
  await autoscaling.getByLabel("Fewest copies").fill("2")
  await autoscaling.getByLabel("Most copies").fill("6")
  await autoscaling.getByRole("button", { name: "Save" }).click()
  await expect.poll(async () => (await owner.get<Saved>(`/resources/${webId}`)).spec.kubernetes?.autoscaling?.max_replicas).toBe(6)
  const scaled = await owner.get<{ spec: { kubernetes?: { autoscaling?: { min_replicas: number; max_replicas: number } } } }>(`/resources/${webId}`)
  expect(scaled.spec.kubernetes?.autoscaling).toMatchObject({ min_replicas: 2, max_replicas: 6 })

  await expect(page.getByRole("region", { name: "Storage in the cluster" }).getByText("Cluster default")).toBeVisible()
  await expect(page.getByRole("region", { name: "Files in storage" }).getByRole("table", { name: "Storage claims" })).toContainText("web-data")
  await review(page, "k8s-settings", shots)
})

test("advanced: generated YAML and an override patch refused for adding privileged", async ({ page }) => {
  await open(page, `/resources/${webId}/settings`)
  await page.getByText("Advanced", { exact: true }).click()
  const yaml = page.getByRole("region", { name: "Generated YAML" })
  await expect(yaml.getByRole("figure", { name: "YAML of Deployment/web" })).toContainText("maxUnavailable: 0%")
  await yaml.getByRole("combobox", { name: "Object" }).click()
  await page.getByRole("option", { name: "Secret/web-secret-env" }).click()
  await expect(yaml.getByRole("figure", { name: "YAML of Secret/web-secret-env" })).toContainText("<redacted>")

  const overrides = page.getByRole("region", { name: "Override patches" })
  const editor = overrides.getByRole("textbox", { name: "Patches (JSON)" })
  await editor.fill(JSON.stringify([{ target: "Deployment/web", type: "json", patch: [{ op: "add", path: "/spec/template/spec/containers/0/securityContext/privileged", value: true }] }], null, 2))
  await overrides.getByRole("button", { name: "Validate" }).click()
  await expect(overrides.getByRole("alert")).toContainText("privileged containers are blocked by the safety rules")
  await editor.fill(JSON.stringify([{ target: "Deployment/web", type: "merge", patch: { metadata: { annotations: { team: "web" } } } }], null, 2))
  await overrides.getByRole("button", { name: "Validate" }).click()
  await expect(overrides.getByRole("figure", { name: "Patched Deployment/web" })).toContainText("team: web")
  await expect(page.getByText("The cluster accepts these patches")).toBeVisible()
  await review(page, "k8s-advanced", shots)
})
