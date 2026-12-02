import { expect, test } from "@playwright/test"
import { Api, defaultOrg, ownerStatePath, unique } from "./support/backend"
import { phaseTwoShots, review, settledPage } from "./support/ui"

// The suite's control plane runs the built-in WireGuard mesh (scripts/e2e-backend.mjs) with no servers yet.
test.describe.configure({ mode: "serial" })

const baseURL = "http://localhost:3100"
const DAY = 86_400

interface MeshSettings {
  provider: string
  cidr_locked: boolean
  overlay_cidr: string | null
  rotation_interval_secs: number
}

interface AuditPage {
  items: { action: string }[]
}

test("instance admins change the key rotation interval on the Private network page", async ({ page }) => {
  const owner = Api.forPage(page)
  const before = await owner.get<MeshSettings>("/mesh")
  expect(before.provider).toBe("wireguard")

  await page.goto("/settings")
  await settledPage(page)
  await page.getByRole("navigation", { name: "Settings" }).getByRole("link", { name: "Private network" }).click()
  await expect(page).toHaveURL(/\/settings\/instance\/network$/)
  await expect(page.getByRole("heading", { level: 1, name: "Private network" })).toBeVisible()
  await expect(page.getByRole("definition").filter({ hasText: "WireGuard (built in)" })).toBeVisible()
  // No server has an address yet, so the range is still editable.
  await expect(page.getByLabel("Overlay range")).toHaveValue(before.overlay_cidr ?? "")

  const save = page.getByRole("button", { name: "Save" })
  await expect(save).toBeDisabled()
  await expect(page.getByRole("switch", { name: "Rotate keys automatically" })).toBeChecked()
  await review(page, "instance-network", phaseTwoShots)

  const every = page.getByLabel("Every")
  await every.fill("14")
  await every.blur()
  await expect(save).toBeEnabled()
  await save.click()
  await expect(page.getByText("Private network settings saved")).toBeVisible()
  await expect.poll(async () => (await owner.get<MeshSettings>("/mesh")).rotation_interval_secs).toBe(14 * DAY)

  await page.reload()
  await settledPage(page)
  await expect(page.getByLabel("Every")).toHaveValue("14")
  await expect(page.getByRole("radio", { name: "Days" })).toBeChecked()

  const audit = await owner.get<AuditPage>("/instance/audit?action=mesh.update")
  expect(audit.items.map((item) => item.action)).toContain("mesh.update")

  // The field keeps the interval inside what the API accepts (1 hour to 366 days).
  await page.getByRole("radio", { name: "Hours" }).click()
  await page.getByLabel("Every").fill("0")
  await page.getByLabel("Every").blur()
  await expect(page.getByLabel("Every")).toHaveValue("1")

  await owner.send("PATCH", "/mesh", { rotation_interval_secs: before.rotation_interval_secs })
})

test("turning rotation off saves 0 (never)", async ({ page }) => {
  const owner = Api.forPage(page)
  const before = await owner.get<MeshSettings>("/mesh")
  await page.goto("/settings/instance/network")
  await settledPage(page)
  await page.getByRole("switch", { name: "Rotate keys automatically" }).click()
  await expect(page.getByText("Keys stay until you rotate a server’s key from its page.")).toBeVisible()
  await page.getByRole("button", { name: "Save" }).click()
  await expect.poll(async () => (await owner.get<MeshSettings>("/mesh")).rotation_interval_secs).toBe(0)
  await owner.send("PATCH", "/mesh", { rotation_interval_secs: before.rotation_interval_secs })
})

// The provider is fixed at install, so the Tailscale fields are reviewed with a Tailscale settings response.
test("a Tailscale mesh shows its login server, tags and a write-only auth key", async ({ page }) => {
  await page.route("**/api/v1/mesh", async (route) => {
    if (route.request().method() !== "GET") return route.continue()
    await route.fulfill({
      json: {
        provider: "tailscale",
        cidr_locked: false,
        control_endpoints: ["100.64.0.1:8443"],
        listen_port: 51820,
        overlay_cidr: null,
        relay_endpoint: null,
        revision: 7,
        rotation_interval_secs: 30 * DAY,
        tailscale: { auth_key_set: true, login_server: "https://headscale.larchwood.example", tags: ["tag:kubeify", "tag:prod"] },
        updated_at: new Date(Date.now() - 3 * DAY * 1000).toISOString(),
      },
    })
  })
  await page.goto("/settings/instance/network")
  await settledPage(page)
  await expect(page.getByRole("definition").filter({ hasText: "Tailscale" })).toBeVisible()
  await expect(page.getByLabel("Login server")).toHaveValue("https://headscale.larchwood.example")
  await expect(page.getByText("tag:prod")).toBeVisible()
  await expect(page.getByRole("switch", { name: "Rotate keys automatically" })).toHaveCount(0)
  await expect(page.getByLabel("Overlay range")).toHaveCount(0)
  await expect(page.getByText("Set", { exact: true })).toBeVisible()
  await expect(page.getByLabel("Auth key", { exact: true })).toHaveCount(0)
  await review(page, "instance-network-tailscale", phaseTwoShots)
  await page.getByRole("button", { name: "Replace auth key" }).click()
  await expect(page.getByLabel("Auth key", { exact: true })).toBeVisible()
  await expect(page.getByLabel("Auth key", { exact: true })).toHaveValue("")
})

test("people who aren't instance admins don't get the page", async ({ browser }, testInfo) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const { items: roles } = await owner.get<{ items: { id: string; key: string }[] }>(`/orgs/${org.id}/roles`)
  const adminRole = roles.find((role) => role.key === "admin")!
  const email = `${unique("mesh-admin")}@larchwood.example`
  const invite = await owner.send<{ token: string }>("POST", `/orgs/${org.id}/invites`, { email, role_id: adminRole.id, send_email: false })
  await owner.dispose()

  const member = await Api.as(undefined, baseURL)
  const password = "willow compass lantern ember"
  await member.send("POST", "/auth/signup", { email, password, display_name: "Mira Mesh", invite_token: invite.token }, 202)
  await member.send("POST", "/auth/login", { email, password })
  const state = testInfo.outputPath("mesh-member-state.json")
  await member.context.storageState({ path: state })
  await member.dispose()

  const context = await browser.newContext({ storageState: state, viewport: { width: 1280, height: 800 } })
  const page = await context.newPage()
  await page.goto("/settings")
  await settledPage(page)
  await expect(page.getByRole("navigation", { name: "Settings" }).getByRole("link", { name: "Private network" })).toHaveCount(0)
  await page.goto("/settings/instance/network")
  await settledPage(page)
  await expect(page.getByText("Only instance admins can see this.")).toBeVisible()
  await expect(page.getByRole("button", { name: "Save" })).toHaveCount(0)
  const response = await page.request.get("/api/v1/mesh")
  expect(response.status()).toBe(403)
  await context.close()
})
