import AxeBuilder from "@axe-core/playwright"
import { expect, test, type Browser, type Page } from "@playwright/test"
import { palette, useSavedTheme } from "./helpers"
import { Api, defaultOrg, ownerStatePath, unique } from "./support/backend"
import { phaseTwoShots, review, settledPage } from "./support/ui"

// No agent can enroll in this suite (that needs a host and the agent binary), so the pool stays
// empty: these cover the empty pool, join commands and permissions. Populated screens are
// reviewed through the gallery's sample-data pages at the end.
test.describe.configure({ mode: "serial" })

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
let viewerState = ""

interface JoinToken {
  id: string
  state: string
  server_name: string | null
  labels: Record<string, string>
  purpose: "apps" | "builds"
}

test.beforeAll(async ({}, testInfo) => {
  const owner = await Api.as(ownerStatePath, baseURL)
  const org = await defaultOrg(owner)
  const { items: roles } = await owner.get<{ items: { id: string; key: string }[] }>(`/orgs/${org.id}/roles`)
  const viewerRole = roles.find((role) => role.key === "viewer")!
  const email = `${unique("pool-viewer")}@larchwood.example`
  const invite = await owner.send<{ token: string }>("POST", `/orgs/${org.id}/invites`, { email, role_id: viewerRole.id, send_email: false })
  await owner.dispose()

  const viewer = await Api.as(undefined, baseURL)
  const password = "granite orchard paper lantern"
  await viewer.send("POST", "/auth/signup", { email, password, display_name: "Pia Pool", invite_token: invite.token }, 202)
  await viewer.send("POST", "/auth/login", { email, password })
  viewerState = testInfo.outputPath("pool-viewer-state.json")
  await viewer.context.storageState({ path: viewerState })
  await viewer.dispose()
})

async function asViewer(browser: Browser): Promise<Page> {
  const context = await browser.newContext({ storageState: viewerState, viewport: { width: 1280, height: 800 } })
  return context.newPage()
}

test("an empty pool offers one primary action: Add server", async ({ page }) => {
  await page.goto("/servers")
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: "Servers" })).toBeVisible()
  await expect(page.getByRole("heading", { name: "No servers yet" })).toBeVisible()
  const add = page.getByRole("button", { name: "Add server" })
  await expect(add).toHaveCount(1)
  await expect(add).toBeEnabled()
  await expect(page.getByRole("table", { name: "Servers" })).toHaveCount(0)
  // The sidebar counts real servers only, so an empty pool shows no number.
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Servers", exact: true })).toBeVisible()
  await review(page, "servers-empty", phaseTwoShots)
})

test("a link to /servers?add=1 opens Add server, and Back returns to where it was", async ({ page }) => {
  // The empty canvas and the empty projects list link here while the pool is empty.
  await page.goto("/settings")
  await settledPage(page)
  await page.goto("/servers?add=1")
  await expect(page.getByRole("dialog", { name: "Add server" })).toBeVisible()
  // The dialog opens once: the address drops the parameter, so a reload doesn't reopen it.
  await expect(page).toHaveURL(/\/servers$/)
  await expect(page.getByRole("dialog", { name: "Add server" }).getByRole("radio", { name: "Runs apps" })).toBeChecked()
  await page.keyboard.press("Escape")
  await expect(page.getByRole("dialog", { name: "Add server" })).toHaveCount(0)
  await page.goBack()
  await expect(page).toHaveURL(/\/settings$/)

  await page.goto("/servers?add=builds")
  await expect(page.getByRole("dialog", { name: "Add server" }).getByRole("radio", { name: "Dedicated build server" })).toBeChecked()
})

test("Add server shows the join command once, then it can be revoked", async ({ page }) => {
  const name = unique("ams")
  await page.goto("/servers")
  await settledPage(page)
  await page.getByRole("button", { name: "Add server" }).click()
  const dialog = page.getByRole("dialog", { name: "Add server" })
  await expect(dialog).toBeVisible()
  await dialog.getByLabel("Name").fill(name)
  const labels = dialog.getByRole("textbox", { name: "Labels" })
  await labels.click()
  await page.keyboard.type("zone=ams tier=edge")
  await dialog.getByRole("radio", { name: "Dedicated build server" }).click()
  await dialog.getByRole("radio", { name: "1 hour" }).click()
  await review(page, "add-server-form", phaseTwoShots)
  await dialog.getByRole("button", { name: "Create join command" }).click()

  const command = dialog.locator("code").filter({ hasText: "KUBEIFY_JOIN_TOKEN=" })
  await expect(command).toBeVisible()
  await expect(command).toContainText("KUBEIFY_JOIN_TOKEN='kbj1_")
  await expect(command).toContainText("--server")
  // The token goes through the environment, never on a command line (ps, /proc/*/cmdline).
  await expect(command).not.toContainText("--token")
  await expect(dialog.getByRole("button", { name: "Copy join command" })).toBeVisible()
  // Where the new server connects, and why that address, under Details.
  await dialog.getByText("Details", { exact: true }).click()
  await expect(dialog.getByText("Connects to", { exact: true })).toBeVisible()
  await expect(dialog.getByText("Waiting for the server to join")).toBeVisible()
  await expect(dialog.getByText(/Expires in (59|60):\d\d/)).toBeVisible()
  await review(page, "add-server-command", phaseTwoShots)
  const shown = (await command.textContent()) ?? ""

  // The server stored the name and labels, and never hands the secret out again.
  const owner = Api.forPage(page)
  const tokens = await owner.get<JoinToken[]>("/join-tokens")
  const stored = tokens.find((token) => token.server_name === name)!
  expect(stored.state).toBe("active")
  expect(stored.labels).toEqual({ tier: "edge", zone: "ams" })
  expect(stored.purpose).toBe("builds")
  const secret = /'(kbj1_[^']+)'/.exec(shown)?.[1] ?? ""
  expect(secret).not.toBe("")
  expect(JSON.stringify(tokens)).not.toContain(secret)

  await dialog.getByRole("button", { name: "Done" }).click()
  await expect(dialog).toBeHidden()
  await page.getByRole("button", { name: "Add server" }).click()
  await expect(dialog.getByRole("button", { name: "Create join command" })).toBeVisible()
  await expect(dialog.locator("code").filter({ hasText: "KUBEIFY_JOIN_TOKEN=" })).toHaveCount(0)
  await page.keyboard.press("Escape")
  await expect(dialog).toBeHidden()

  const unused = page.getByRole("table", { name: "Unused join commands" })
  const row = unused.getByRole("row").filter({ hasText: name })
  await expect(row).toBeVisible()
  await expect(row).toContainText("zone=ams")
  await review(page, "servers-join-commands", phaseTwoShots)

  // Revoking asks first; cancelling keeps the command.
  await page.getByRole("button", { name: `Revoke join command for ${name}` }).click()
  const confirm = page.getByRole("alertdialog", { name: `Revoke the join command for ${name}?` })
  await expect(confirm).toContainText("Servers that already joined are not affected")
  await review(page, "servers-revoke-confirm", phaseTwoShots)
  await confirm.getByRole("button", { name: "Cancel" }).click()
  await expect(confirm).toBeHidden()
  await expect(row).toBeVisible()
  expect((await owner.get<JoinToken[]>("/join-tokens")).find((token) => token.id === stored.id)?.state).toBe("active")
  await page.getByRole("button", { name: `Revoke join command for ${name}` }).click()
  await confirm.getByRole("button", { name: "Revoke" }).click()
  await expect(page.getByText(`Revoked the join command for ${name}`)).toBeVisible()
  await expect(row).toHaveCount(0)
  await expect.poll(async () => (await owner.get<JoinToken[]>("/join-tokens")).find((token) => token.id === stored.id)?.state).toBe("revoked")
})

test("labels that the API would refuse are caught in the form", async ({ page }) => {
  await page.goto("/servers")
  await settledPage(page)
  await page.getByRole("button", { name: "Add server" }).click()
  const dialog = page.getByRole("dialog", { name: "Add server" })
  await dialog.getByRole("textbox", { name: "Labels" }).click()
  await page.keyboard.type("Role=Builder")
  await dialog.getByRole("button", { name: "Create join command" }).click()
  await expect(dialog.getByText(/“Role” isn’t a valid key/)).toBeVisible()
  await expect(dialog.locator("code").filter({ hasText: "KUBEIFY_JOIN_TOKEN=" })).toHaveCount(0)
  await page.keyboard.press("Escape")
})

test("the palette lists Add server and opens the dialog from anywhere", async ({ page }) => {
  await page.goto("/projects")
  await settledPage(page)
  await page.keyboard.press("Control+k")
  await page.keyboard.type("add server")
  await expect(palette(page).getByRole("option").first()).toHaveText("Add server")
  await page.keyboard.press("Enter")
  await expect(page).toHaveURL(/\/servers$/)
  await expect(page.getByRole("dialog", { name: "Add server" })).toBeVisible()
  await page.keyboard.press("Escape")
})

test("an unknown server says so", async ({ page }) => {
  await page.goto("/servers/0193b3f2-0000-7000-8000-00000000dead")
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: "Server not found" })).toBeVisible()
  await expect(page.getByRole("link", { name: "Go to Servers" })).toBeVisible()
  await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0)
  // An ID that isn't one is the same dead link, not an error to retry.
  await page.goto("/servers/not-a-server")
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: "Server not found" })).toBeVisible()
})

test("people without instance:servers can look but not add or revoke", async ({ browser }) => {
  // A token another admin left behind must not show to them.
  const owner = await Api.as(ownerStatePath, baseURL)
  const left = await owner.send<JoinToken>("POST", "/join-tokens", { server_name: unique("left") }, 201)

  const page = await asViewer(browser)
  await page.goto("/servers")
  await settledPage(page)
  await expect(page.getByRole("heading", { name: "No servers yet" })).toBeVisible()
  const add = page.getByRole("button", { name: "Add server" })
  await expect(add).toHaveAttribute("aria-disabled", "true")
  await expect(add).toHaveAccessibleDescription("Only Kubeify admins can change servers.")
  await expect(page.getByRole("table", { name: "Unused join commands" })).toHaveCount(0)
  await expect(page.getByRole("button", { name: /^Revoke/ })).toHaveCount(0)
  await review(page, "servers-viewer", phaseTwoShots)

  await page.keyboard.press("Control+k")
  await page.keyboard.type("add server")
  await expect(palette(page).getByRole("option", { name: "Add server" })).toHaveCount(0)
  await page.keyboard.press("Escape")
  await page.context().close()

  await owner.send("DELETE", `/join-tokens/${left.id}`)
  await owner.dispose()
})

for (const theme of ["light", "dark"] as const) {
  test(`the revoke confirmation has no axe violations (${theme})`, async ({ page }) => {
    const owner = await Api.as(ownerStatePath, baseURL)
    const name = unique("axe")
    const token = await owner.send<JoinToken>("POST", "/join-tokens", { server_name: name }, 201)
    await useSavedTheme(page, theme, "/servers")
    await settledPage(page)
    await page.getByRole("button", { name: `Revoke join command for ${name}` }).click()
    await expect(page.getByRole("alertdialog")).toBeVisible()
    await page.waitForTimeout(300)
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze()
    expect(results.violations.map((v) => ({ id: v.id, nodes: v.nodes.map((n) => n.target.join(" ")) }))).toEqual([])
    await page.keyboard.press("Escape")
    await owner.send("DELETE", `/join-tokens/${token.id}`)
    await owner.dispose()
  })
}

// Populated states come from the real components with sample data until an agent can join in CI.
test("sample servers list and server overview", async ({ page }) => {
  await page.goto("/_gallery/screens/server-pool")
  await settledPage(page)
  const table = page.getByRole("table", { name: "Servers" })
  await expect(table.getByRole("row").nth(1)).toContainText("Offline for 12 min")
  await expect(table).toContainText("Warning, disk 88% full")
  await review(page, "servers-sample", phaseTwoShots)

  await page.goto("/_gallery/screens/server-host")
  await settledPage(page)
  await expect(page.getByRole("heading", { level: 1, name: "fra-1" })).toBeVisible()
  await expect(page.getByRole("heading", { name: "Private network" })).toBeVisible()
  await expect(page.getByRole("heading", { name: "Firewall" })).toBeVisible()
  await page.getByText("Firewall rules", { exact: true }).click()
  await expect(page.getByRole("region", { name: "Firewall rules" }).or(page.getByLabel("Firewall rules", { exact: true }))).toContainText("policy drop")
  const peers = page.getByRole("table", { name: "Other servers on the private network" })
  await expect(peers.getByRole("row").filter({ hasText: "lon-1" })).toContainText("relay")
  await expect(peers.getByRole("row").filter({ hasText: "ams-1" })).not.toContainText("relay")
  await expect(page.getByText("The firewall was changed outside Kubeify")).toBeVisible()
  await expect(page.getByRole("list", { name: "Changes to Kubeify’s rules → current rules" })).toContainText("tcp dport 8080 accept")
  await page.getByRole("button", { name: "Test connection" }).click()
  await expect(page.getByText("Answered in 38 ms")).toBeVisible()
  await review(page, "server-overview-sample", phaseTwoShots)

  await page.getByRole("button", { name: "Rotate key" }).click()
  const confirm = page.getByRole("alertdialog", { name: "Rotate this server’s private network key?" })
  await expect(confirm).toContainText("Connections stay up")
  await review(page, "server-rotate-key-sample", phaseTwoShots)
  await confirm.getByRole("button", { name: "Rotate key" }).click()
  await expect(confirm).toBeHidden()

  for (const [tab, text] of [
    ["Apps", "shown on a real server"],
    ["Updates", "shown on a real server"],
    ["Terminal", "shown on a real server"],
  ] as const) {
    await page.getByRole("tab", { name: tab }).click()
    await expect(page.getByText(text)).toBeVisible()
  }
  await page.getByRole("tab", { name: "Updates" }).click()
  await review(page, "server-updates-sample", phaseTwoShots)
})

test("server events read in plain language, security ones stand out", async ({ page }) => {
  await page.goto("/_gallery/screens/server-host")
  await settledPage(page)
  const events = page.getByRole("table", { name: "Recent events" })
  const copied = events.getByRole("row").filter({ hasText: "Outdated certificate refused" })
  await expect(copied).toBeVisible()
  await expect(copied).toContainText("superseded certificate")
  await expect(events).not.toContainText("cert_superseded")
  await expect(events.getByRole("row").filter({ hasText: "Server joined" })).toBeVisible()
})
