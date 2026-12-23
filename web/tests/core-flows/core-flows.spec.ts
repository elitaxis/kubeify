import { expect, test, type Page } from "@playwright/test"
import { expectAccessibleInBothThemes, settledPage } from "../e2e/support/ui"
import { control, owner, ownerStatePath, psql, runtime, throughEdge } from "./support/runtime"

// The core flows of the spec (§13) in a browser against a real runtime: setup, a server joining with the
// command from the UI, GitHub (manifest flow, installation, a push that deploys), an image deploy reached
// through the edge, a rollback, and a database backup restored from MinIO. One fresh install, in order.
test.describe.configure({ mode: "serial" })

// traefik/whoami answers with "Name: $WHOAMI_NAME", so a variable change is visible through the edge.
const WHOAMI = "mirror.gcr.io/traefik/whoami:v1.11.0@sha256:200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"
const appHost = "hello.core-flows.example.com"

let serverName = ""
let projectId = ""
let appId = ""
let databaseId = ""
let databaseSlug = ""

async function open(page: Page, url: string) {
  await page.goto(url)
  await settledPage(page)
}

// Deploy from the resource page ("Deploy" the first time, "Deploy changes" after a change) and wait on the
// deployment page until it settles.
async function deployFromResource(page: Page, resourceId: string, name: string, number: number) {
  await open(page, `/resources/${resourceId}`)
  const label = number === 1 ? "Deploy" : "Deploy changes"
  await page.getByRole("button", { name: label, exact: true }).click()
  const dialog = page.getByRole("dialog", { name: number === 1 ? `Deploy ${name}` : `Deploy changes to ${name}` })
  if (number > 1) await expect(dialog).toContainText("WHOAMI_NAME")
  await dialog.getByRole("button", { name: label, exact: true }).click()
  await expect(page).toHaveURL(/\/deployments\/[0-9a-f-]+$/)
  await expect(page.getByRole("heading", { level: 1, name: `Deploy #${number}` })).toBeVisible()
  await expectSucceeded(page)
}

async function expectSucceeded(page: Page) {
  const main = page.locator("main")
  await expect(main).toContainText(/Succeeded|Failed|Cancelled/, { timeout: 240_000 })
  await expect(main, await main.innerText()).toContainText("Succeeded")
}

// psql that reports a database still starting as "" (for polling).
function tryPsql(resourceId: string, statement: string): string {
  try {
    return psql(resourceId, statement)
  } catch {
    return ""
  }
}

// What the app answers through the edge router, by Host header.
async function answer(): Promise<string> {
  const { status, body } = await throughEdge(appHost)
  return status === 200 ? (/^Name: (.*)$/m.exec(body)?.[1]?.trim() ?? "") : `HTTP ${status}`
}

test("setup: the owner account and the organization", async ({ page }) => {
  const { setupToken } = runtime()
  await page.goto("/projects")
  await expect(page).toHaveURL(/\/setup$/)
  await expect(page.getByRole("heading", { level: 1, name: "Create the owner account" })).toBeVisible()
  await settledPage(page)
  await expectAccessibleInBothThemes(page)

  await page.getByLabel("Setup token").fill(setupToken)
  await page.getByLabel("Organization name").fill(owner.org)
  await page.getByLabel("Your name").fill(owner.name)
  await page.getByLabel("Email").fill(owner.email)
  await page.getByLabel("Password").fill(owner.password)
  await page.getByRole("button", { name: "Create owner account" }).click()
  await expect(page.getByRole("heading", { level: 1, name: "Add a second sign-in step" })).toBeVisible()
  await page.getByRole("button", { name: "Skip for now" }).click()

  await expect(page).toHaveURL(/\/overview$/)
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible()
  await expect(page.getByRole("complementary", { name: "Sidebar" }).getByRole("link", { name: owner.org })).toBeVisible()
  await settledPage(page)
  await expectAccessibleInBothThemes(page)
  await page.context().storageState({ path: ownerStatePath })
})

test.describe("signed in", () => {
  test.use({ storageState: ownerStatePath })

  test("a server joins with the command from Add server", async ({ page }) => {
    serverName = "core-1"
    await open(page, "/servers")
    await page.getByRole("button", { name: "Add server" }).first().click()
    const dialog = page.getByRole("dialog", { name: "Add server" })
    await dialog.getByLabel("Name").fill(serverName)
    await dialog.getByRole("button", { name: "Create join command" }).click()
    const command = dialog.locator("code").filter({ hasText: "KUBEIFY_JOIN_TOKEN=" })
    await expect(command).toBeVisible()
    const token = /'(kbj1_[^']+)'/.exec((await command.textContent()) ?? "")?.[1] ?? ""
    expect(token).not.toBe("")
    await expectAccessibleInBothThemes(page)

    // What `kubeify-agent enroll` does on the host, done by the runtime's agent with the copied token.
    const joined = await control<{ server_id: string }>("POST", "/agent", { token })
    await expect(dialog.getByText("Waiting for the server to join")).toBeHidden({ timeout: 60_000 })
    await page.keyboard.press("Escape")

    await open(page, `/servers/${joined.server_id}`)
    await expect(page.getByRole("heading", { level: 1, name: serverName })).toBeVisible()
    await expect(page.locator("main")).toContainText(/Online/, { timeout: 60_000 })
    await settledPage(page)
    await expectAccessibleInBothThemes(page)
  })

  test("GitHub: the manifest flow, an installation, and a push that deploys", async ({ page }) => {
    const { githubWebUrl } = runtime()
    await open(page, "/settings/integrations/github")
    await page.getByRole("button", { name: "Connect GitHub" }).first().click()
    const dialog = page.getByRole("dialog", { name: "Connect GitHub" })
    await dialog.getByLabel("GitHub organization").fill("acme")
    await dialog.getByText("GitHub Enterprise Server").click()
    await dialog.getByLabel("Server URL").fill(githubWebUrl)
    await dialog.getByRole("button", { name: "Continue on GitHub" }).click()

    // The mock's "Create GitHub App" page, then back to Kubeify with a code (never github.com).
    await expect(page).toHaveURL(new RegExp(`^${githubWebUrl}/organizations/acme/settings/apps/new`))
    await page.getByRole("button", { name: /^Create GitHub App for/ }).click()
    await expect(page).toHaveURL(/\/settings\/integrations\/github\/callback\?code=good-code/)
    await expect(page.getByText(/is connected$/)).toBeVisible()
    await settledPage(page)
    await expectAccessibleInBothThemes(page)

    // Install it (GitHub opens in a new tab and comes back to the setup URL).
    const [install] = await Promise.all([page.waitForEvent("popup"), page.getByRole("link", { name: "Install on GitHub" }).click()])
    await install.getByRole("button", { name: "Install on acme" }).click()
    await expect(install).toHaveURL(/\/settings\/integrations\/github\?app=.*installation_id=77/)
    await install.close()

    await page.getByRole("link", { name: "Open the app in Kubeify" }).click()
    await settledPage(page)
    await page.getByRole("button", { name: "Sync from GitHub" }).click()
    const installations = page.getByRole("table", { name: "Installations" })
    await expect(installations.getByRole("row", { name: /acme/ })).toContainText("1 chosen repository")
    await settledPage(page)
    await expectAccessibleInBothThemes(page)
    await installations.getByRole("button", { name: /acme/ }).click()
    const repos = page.getByRole("dialog", { name: "Repositories of acme" })
    await expect(repos.getByRole("table").getByText("acme/api")).toBeVisible()
    await page.keyboard.press("Escape")

    // A project with an app built from acme/api that deploys on every push.
    await open(page, "/projects")
    await page.getByRole("button", { name: "New project" }).first().click()
    const project = page.getByRole("dialog", { name: "New project" })
    await project.getByLabel("Name", { exact: true }).fill("Storefront")
    await project.getByLabel("Environments").fill("production")
    await project.getByRole("button", { name: "Create project" }).click()
    await expect(page).toHaveURL(/\/projects\/[0-9a-f-]+/)
    projectId = /\/projects\/([0-9a-f-]+)/.exec(page.url())![1]!
    await open(page, `/projects/${projectId}/new?environment=production`)
    await page.getByRole("radio", { name: "GitHub" }).click()
    await page.getByRole("combobox", { name: "GitHub account" }).click()
    await page.getByRole("option", { name: "acme" }).click()
    await page.getByRole("combobox", { name: "Repository" }).fill("acme/a")
    await page.getByRole("option", { name: /acme\/api/ }).click()
    await expect(page.getByLabel("Branch")).toHaveValue("main")
    await expect(page.getByRole("switch", { name: "Deploy on every push" })).toBeChecked()
    await page.getByLabel("Name", { exact: true }).fill("shop")
    await page.getByRole("combobox", { name: "Server" }).click()
    await page.getByRole("option", { name: serverName }).click()
    await page.getByRole("button", { name: "Create app" }).click()
    await expect(page).toHaveURL(/\/resources\/[0-9a-f-]+$/)
    const shopId = page.url().split("/").pop()!

    // GitHub delivers a push: Kubeify starts a deploy of the pushed commit. With one server and no build server,
    // it builds on the app's own server (n54). The mock serves no Git, so the build stops at the clone; a real
    // clone, BuildKit and the managed registry are covered by crates/server/tests/github_e2e.rs.
    const sha = "5e1f0c2d3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d"
    const delivered = await control<{ status: number }>("POST", "/github/push", { ref: "refs/heads/main", after: sha, message: "ship the storefront" })
    expect(delivered.status).toBe(202)
    await open(page, `/resources/${shopId}/deployments`)
    const deployments = page.getByRole("table", { name: "Deployments of shop" })
    await expect(deployments.getByRole("link", { name: "#1" })).toBeVisible({ timeout: 60_000 })
    await expect(deployments.getByRole("row", { name: /#1/ })).toContainText(sha.slice(0, 7))
    await deployments.getByRole("link", { name: "#1" }).click()
    await expect(page.getByRole("heading", { level: 1, name: "Deploy #1" })).toBeVisible()
    await expect(page.locator("main")).toContainText("octocat")
    await expect(page.locator("main")).toContainText(`Building on ${serverName}`, { timeout: 60_000 })
    await expect(page.locator("main")).not.toContainText(/no build server|dedicated build server/)
    await settledPage(page)
    await expectAccessibleInBothThemes(page)

    // The delivery is on the app's page.
    await open(page, "/settings/integrations/github")
    await page.getByRole("table", { name: "GitHub apps" }).getByRole("link").first().click()
    await settledPage(page)
    await expect(page.getByRole("table", { name: "Recent deliveries" }).getByRole("row", { name: /^Push / })).toBeVisible()
  })

  test("deploy: an image app, its variable and domain, reached through the edge", async ({ page }) => {
    await open(page, `/projects/${projectId}/new?environment=production`)
    await page.getByLabel("Name", { exact: true }).fill("hello")
    await page.getByLabel("Image").fill(WHOAMI)
    await page.getByRole("combobox", { name: "Server" }).click()
    await page.getByRole("option", { name: serverName }).click()
    await page.getByText("Ports and health check", { exact: true }).click()
    await page.getByRole("button", { name: "Add port" }).click()
    await page.getByLabel("Port in the app").fill("80")
    await page.getByRole("button", { name: "Create app" }).click()
    await expect(page).toHaveURL(/\/resources\/[0-9a-f-]+$/)
    appId = page.url().split("/").pop()!

    await open(page, `/resources/${appId}/environment`)
    await page.getByRole("button", { name: "Add variable" }).click()
    const variable = page.getByRole("dialog", { name: "Add variable" })
    await variable.getByLabel("Name").fill("WHOAMI_NAME")
    await variable.locator('[contenteditable="true"]').fill("release-one")
    await variable.getByRole("button", { name: "Add variable" }).click()
    await expect(page.getByRole("table", { name: "Variables of hello", exact: true }).getByRole("row", { name: /WHOAMI_NAME/ })).toContainText("release-one")

    await open(page, `/resources/${appId}/domains`)
    // A new app is private: its empty Domains tab offers a custom domain (no wildcard base in this suite).
    await page.getByRole("button", { name: "Add custom domain" }).click()
    const domain = page.getByRole("dialog", { name: "Add domain" })
    await domain.getByLabel("Domain").fill(appHost)
    // No certificate can be issued in a test (no public DNS, no real CA): serve plain HTTP.
    await domain.getByText("HTTPS and Cloudflare", { exact: true }).click()
    const redirect = domain.getByRole("switch", { name: "Redirect HTTP to HTTPS" })
    if (await redirect.isChecked()) await redirect.click()
    await domain.getByRole("button", { name: "Add domain" }).click()
    await expect(domain).toBeHidden()
    await expect(page.locator("main")).toContainText(appHost)

    await deployFromResource(page, appId, "hello", 1)
    await settledPage(page)
    await expectAccessibleInBothThemes(page)
    await expect.poll(answer, { timeout: 90_000, intervals: [500, 1000, 2000] }).toBe("release-one")

    await open(page, `/resources/${appId}`)
    await expect(page.getByRole("heading", { level: 1, name: "hello" })).toBeVisible()
    // The first release is what runs: nothing counts as "not deployed" (the dry run made before it finished is dropped).
    await expect(page.getByRole("button", { name: "Redeploy" })).toBeVisible()
    await expect(page.getByText(/not deployed/)).toHaveCount(0)
    await expectAccessibleInBothThemes(page)
  })

  test("rollback: a second release, then back to the first from the UI", async ({ page }) => {
    await open(page, `/resources/${appId}/environment`)
    await page.getByRole("button", { name: "Actions for WHOAMI_NAME" }).click()
    await page.getByRole("menuitem", { name: "Edit…" }).click()
    const edit = page.getByRole("dialog", { name: "Edit WHOAMI_NAME" })
    const editor = edit.locator('[contenteditable="true"]')
    await editor.click()
    await editor.press("ControlOrMeta+a")
    await editor.pressSequentially("release-two")
    await edit.getByRole("button", { name: "Save variable" }).click()
    await expect(page.getByRole("table", { name: "Variables of hello", exact: true }).getByRole("row", { name: /WHOAMI_NAME/ })).toContainText("release-two")

    await deployFromResource(page, appId, "hello", 2)
    await expect.poll(answer, { timeout: 90_000, intervals: [500, 1000, 2000] }).toBe("release-two")

    await open(page, `/resources/${appId}/deployments`)
    const table = page.getByRole("table", { name: "Deployments of hello" })
    await expect(table.getByRole("row", { name: /#2/ })).toContainText("Current")
    await expectAccessibleInBothThemes(page)
    await table.getByRole("button", { name: "Actions for deploy #1" }).click()
    await page.getByRole("menuitem", { name: "Roll back to #1…" }).click()
    const confirm = page.getByRole("dialog", { name: "Roll back hello to #1?" })
    await confirm.getByRole("button", { name: "Roll back to #1" }).click()
    await expect(page).toHaveURL(/\/deployments\/[0-9a-f-]+$/)
    await expect(page.getByRole("heading", { level: 1, name: "Deploy #3" })).toBeVisible()
    await expectSucceeded(page)
    await expect.poll(answer, { timeout: 90_000, intervals: [500, 1000, 2000] }).toBe("release-one")

    // The rollback runs #1's snapshot; the saved variable stays release-two. The primary keeps the rollback
    // (Redeploy), the drift is a quiet, explicit choice, and #2 is a step forward.
    await open(page, `/resources/${appId}`)
    await expect(page.getByText("Rolled back to #1,")).toBeVisible()
    await expect(page.getByRole("button", { name: "1 saved change not deployed" })).toBeVisible()
    await expect(page.getByRole("button", { name: "Redeploy" })).toBeVisible()
    await expect(page.getByRole("button", { name: "Return to #2" })).toBeVisible()
    await page.getByRole("button", { name: "1 saved change not deployed" }).click()
    const apply = page.getByRole("dialog", { name: "Deploy changes to hello" })
    await expect(apply).toContainText("WHOAMI_NAME")
    await apply.getByRole("button", { name: "Cancel" }).click()
  })

  test("backup and restore: a Postgres database to MinIO and back", async ({ page }) => {
    const { minioEndpoint, minioBucket, minioAccessKey, minioSecretKey } = runtime()

    // MinIO runs on this machine: allow private endpoints, add it as an S3 destination and test it.
    await open(page, "/backups/destinations")
    const allow = page.getByRole("switch", { name: "Allow private and loopback addresses" })
    await allow.click()
    await expect(allow).toBeChecked()
    await page.getByRole("button", { name: "Add destination" }).first().click()
    const dialog = page.getByRole("dialog", { name: "Add destination" })
    await dialog.getByLabel("Name", { exact: true }).fill("minio")
    await dialog.getByLabel("Endpoint").fill(minioEndpoint)
    await dialog.getByLabel("Region").fill("us-east-1")
    await dialog.getByLabel("Bucket").fill(minioBucket)
    await dialog.getByLabel("Access key ID").fill(minioAccessKey)
    await dialog.getByLabel("Secret access key").fill(minioSecretKey)
    await dialog.getByText("More options", { exact: true }).click()
    const pathStyle = dialog.getByRole("switch", { name: "Path-style requests" })
    if (!(await pathStyle.isChecked())) await pathStyle.click()
    await dialog.getByRole("button", { name: "Add destination" }).click()
    const added = page.getByRole("dialog", { name: "Added minio" })
    await added.getByRole("button", { name: "Test connection" }).click()
    await expect(added.getByText("Connected")).toBeVisible({ timeout: 60_000 })
    await page.keyboard.press("Escape")
    await settledPage(page)
    await expectAccessibleInBothThemes(page)

    // A one-click Postgres database with a row in it.
    await open(page, `/projects/${projectId}/new?environment=production`)
    await page.getByRole("radio", { name: "Database" }).click()
    await page.getByRole("radio", { name: /PostgreSQL/ }).click()
    await page.getByLabel("Name", { exact: true }).fill("ledger")
    await page.getByRole("combobox", { name: "Server" }).click()
    await page.getByRole("option", { name: serverName }).click()
    await page.getByRole("button", { name: /^Create/ }).click()
    await expect(page).toHaveURL(/\/resources\/[0-9a-f-]+$/)
    databaseId = page.url().split("/").pop()!
    databaseSlug = "ledger"
    await expect(page.locator("main")).toContainText(/Running|Healthy/, { timeout: 240_000 })
    // A database that just started has nothing "not deployed" (the audit saw "43 changes not deployed" here).
    await expect(page.getByText(/not deployed/)).toHaveCount(0)
    await expect.poll(() => tryPsql(databaseId, "SELECT 1"), { timeout: 60_000 }).toBe("1")
    psql(databaseId, "CREATE TABLE notes (id int primary key, body text); INSERT INTO notes VALUES (1, 'kept by the backup')")

    // Back up now, to MinIO.
    await open(page, `/backups/resources/${databaseId}`)
    await page.getByRole("button", { name: "Back up now" }).click()
    const now = page.getByRole("dialog", { name: `Back up ${databaseSlug} now` })
    await now.getByRole("button", { name: "Back up now" }).click()
    await expect(now).toBeHidden()
    const history = page.getByRole("table", { name: `Backups of ${databaseSlug}` })
    await expect(history.getByRole("row").nth(1)).toContainText("Stored in 1 of 1", { timeout: 180_000 })
    await settledPage(page)
    await expectAccessibleInBothThemes(page)

    // The data changes after the backup.
    psql(databaseId, "UPDATE notes SET body = 'changed later' WHERE id = 1; INSERT INTO notes VALUES (2, 'added later')")
    expect(psql(databaseId, "SELECT string_agg(body, ',' ORDER BY id) FROM notes")).toBe("changed later,added later")

    // Restore over the live database from the backup's page.
    await history.getByRole("row").nth(1).getByRole("link").first().click()
    await expect(page.getByRole("heading", { name: `Backup of ${databaseSlug}` })).toBeVisible()
    await settledPage(page)
    await expectAccessibleInBothThemes(page)
    await page.getByRole("button", { name: "Restore…" }).click()
    const restore = page.getByRole("dialog", { name: `Restore ${databaseSlug}` })
    await restore.getByRole("radio", { name: "Replace this resource’s data" }).click()
    await restore.getByLabel(`Type ${databaseSlug} to confirm`).fill(databaseSlug)
    await restore.getByRole("button", { name: "Restore and replace data" }).click()
    const progress = page.getByRole("dialog", { name: `Restoring into ${databaseSlug}` })
    await expect(progress.getByRole("button", { name: "Done" })).toBeVisible({ timeout: 240_000 })
    await expect(progress.locator("pre")).toHaveCount(0)
    await expect.poll(() => tryPsql(databaseId, "SELECT string_agg(body, ',' ORDER BY id) FROM notes"), { timeout: 60_000 }).toBe("kept by the backup")
  })
})
