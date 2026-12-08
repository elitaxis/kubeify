import AxeBuilder from "@axe-core/playwright"
import { expect, test } from "@playwright/test"
import { useSavedTheme } from "./helpers"
import { Api, defaultOrg, ownerStatePath, unique } from "./support/backend"
import { phaseTwoShots, review, settledPage } from "./support/ui"

// The suite's control plane runs the built-in WireGuard mesh (scripts/e2e-backend.mjs) with no servers yet.
test.describe.configure({ mode: "serial" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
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
  // Instance settings have their own list, one step in from the organization's.
  await page.getByRole("navigation", { name: "Settings" }).getByRole("link", { name: "Instance" }).click()
  await expect(page).toHaveURL(/\/settings\/instance\/overview$/)
  await page.getByRole("navigation", { name: "Instance settings" }).getByRole("link", { name: "Private network" }).click()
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

test("the stored Tailscale auth key can be removed, after a confirmation", async ({ page }) => {
  const settings = {
    provider: "tailscale",
    cidr_locked: false,
    control_endpoints: ["100.64.0.1:8445"],
    control_endpoint_public: false,
    listen_port: 51820,
    overlay_cidr: null,
    relay_endpoint: null,
    revision: 7,
    rotation_interval_secs: 30 * DAY,
    tailscale: { auth_key_set: true, login_server: null, tags: ["tag:kubeify"] },
    updated_at: new Date(Date.now() - DAY * 1000).toISOString(),
  }
  const sent: unknown[] = []
  await page.route("**/api/v1/mesh", async (route) => {
    if (route.request().method() === "PATCH") {
      sent.push(route.request().postDataJSON())
      return route.fulfill({ json: { ...settings, tailscale: { ...settings.tailscale, auth_key_set: false }, revision: 8 } })
    }
    return route.fulfill({ json: settings })
  })
  await page.goto("/settings/instance/network")
  await settledPage(page)
  await page.getByRole("button", { name: "Remove auth key" }).click()
  const confirm = page.getByRole("alertdialog", { name: "Remove the stored auth key?" })
  await expect(confirm).toContainText("New servers can’t join the tailnet")
  // Cancelling sends nothing.
  await confirm.getByRole("button", { name: "Cancel" }).click()
  await expect(confirm).toBeHidden()
  expect(sent).toEqual([])
  await page.getByRole("button", { name: "Remove auth key" }).click()
  await review(page, "instance-network-remove-key", phaseTwoShots)
  await confirm.getByRole("button", { name: "Remove key" }).click()
  await expect(page.getByText("Removed the Tailscale auth key")).toBeVisible()
  expect(sent).toEqual([{ tailscale_auth_key: "" }])
  // No key stored now: the field to set one is shown instead of "Set".
  await expect(page.getByLabel("Auth key", { exact: true })).toBeVisible()
})

for (const theme of ["light", "dark"] as const) {
  test(`the key removal confirmation has no axe violations (${theme})`, async ({ page }) => {
    await page.route("**/api/v1/mesh", (route) =>
      route.fulfill({
        json: {
          provider: "tailscale",
          cidr_locked: false,
          control_endpoints: [],
          control_endpoint_public: true,
          listen_port: 51820,
          overlay_cidr: null,
          relay_endpoint: null,
          revision: 3,
          rotation_interval_secs: 0,
          tailscale: { auth_key_set: true, login_server: null, tags: ["tag:kubeify"] },
          updated_at: new Date().toISOString(),
        },
      }),
    )
    await useSavedTheme(page, theme, "/settings/instance/network")
    await settledPage(page)
    // The bootstrap fallback is called out.
    await expect(page.getByText("The control endpoint is still public")).toBeVisible()
    await page.getByRole("button", { name: "Remove auth key" }).click()
    await expect(page.getByRole("alertdialog")).toBeVisible()
    await page.waitForTimeout(300)
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze()
    expect(results.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.target.join(" ")) }))).toEqual([])
  })
}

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
  // The gate follows the effective instance:servers permission and says why in one line.
  await expect(page.getByText("You can’t change the private network.")).toBeVisible()
  await expect(page.getByText("It needs the instance:servers permission, which instance admins have.")).toBeVisible()
  await expect(page.getByRole("button", { name: "Save" })).toHaveCount(0)
  const response = await page.request.get("/api/v1/mesh")
  expect(response.status()).toBe(403)

  // Whatever the session flag says, the page follows what /me/permissions grants.
  await page.route("**/api/v1/me/permissions**", async (route) => {
    const real = await route.fetch()
    const body = (await real.json()) as { instance_permissions: string[] }
    await route.fulfill({ response: real, json: { ...body, instance_permissions: [...body.instance_permissions, "instance:servers"] } })
  })
  await page.route("**/api/v1/mesh", (route) =>
    route.fulfill({
      json: {
        provider: "wireguard",
        cidr_locked: true,
        control_endpoints: ["10.213.128.1:8445"],
        control_endpoint_public: false,
        listen_port: 51820,
        overlay_cidr: "10.213.128.0/17",
        relay_endpoint: null,
        revision: 2,
        rotation_interval_secs: 30 * DAY,
        tailscale: null,
        updated_at: new Date().toISOString(),
      },
    }),
  )
  await page.reload()
  await settledPage(page)
  await expect(page.getByText("You can’t change the private network.")).toHaveCount(0)
  await expect(page.getByRole("button", { name: "Save" })).toBeVisible()
  await context.close()
})
