import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, inviteMember, ownerStatePath, roleId } from "./support/backend"
import { expectAccessibleInBothThemes, settledPage } from "./support/ui"

// The page where an app (an AI assistant) asks for access. Signing in, permissions and the account are the real API;
// the three OAuth endpoints are answered here, so each kind of app can ask without one being registered.

const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const callback = "http://localhost:4312/callback"

const request = {
  client_id: "kbd_eyJuYW1lIjoiQ2xhdWRlIENvZGUifQ",
  redirect_uri: callback,
  response_type: "code",
  code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  code_challenge_method: "S256",
  scope: "org:read deploy:create",
  state: "a+b/c==&d",
  resource: "http://localhost:3100/api/mcp",
}
const consentPath = (changes: Partial<typeof request> = {}) => `/oauth/authorize?${new URLSearchParams({ ...request, ...changes })}`

const view = { client_name: "Claude Code", client_host: null, redirect_host: "localhost", redirect_loopback: true, requested_permissions: [], requested_instance_permissions: [] }

interface Sent {
  checked: unknown[]
  approved: Record<string, unknown>[]
  denied: unknown[]
}

async function answerOauth(page: Page, changes: Record<string, unknown> = {}, redirectUrl = `${callback}?code=kbo_sample&state=x`): Promise<Sent> {
  const sent: Sent = { checked: [], approved: [], denied: [] }
  await page.route("**/api/v1/oauth/authorize/check", (route) => {
    sent.checked.push(route.request().postDataJSON())
    return route.fulfill({ json: { ...view, ...changes } })
  })
  await page.route("**/api/v1/oauth/authorize", (route) => {
    sent.approved.push(route.request().postDataJSON())
    return route.fulfill({ json: { redirect_url: redirectUrl } })
  })
  await page.route("**/api/v1/oauth/authorize/deny", (route) => {
    sent.denied.push(route.request().postDataJSON())
    return route.fulfill({ json: { redirect_url: `${callback}?error=access_denied` } })
  })
  await page.route("http://localhost:4312/**", (route) => route.fulfill({ contentType: "text/html", body: "<h1>Back in the app</h1>" }))
  return sent
}

test("it says who is asking and starts at view only; allowing sends exactly that", async ({ page }) => {
  const sent = await answerOauth(page)
  await page.goto(consentPath())
  await expect(page.getByRole("heading", { level: 1, name: "Let this app use Kubeify?" })).toBeVisible()
  await expect(page.getByText("The app gave this name itself. Kubeify can’t check it.")).toBeVisible()
  await expect(page.getByText("This gives access to an app on this computer")).toBeVisible()
  await expect(page.getByRole("radio", { name: "View only" })).toBeChecked()
  await expect(page.getByRole("combobox", { name: "Expires after" })).toContainText("90 days")
  await settledPage(page)
  await expectAccessibleInBothThemes(page)
  expect(sent.checked.at(-1)).toEqual(request)

  await page.getByRole("button", { name: "Allow access" }).dblclick()
  await expect(page.getByRole("heading", { name: "Back in the app" })).toBeVisible()
  expect(sent.approved).toHaveLength(1)
  expect(sent.approved[0]).toMatchObject({
    request,
    permissions: ["backup:read", "env:read", "log:read", "member:read", "org:read", "project:read", "resource:read", "server:read"],
    instance_permissions: [],
    expires_in_days: 90,
  })
})

test("what the app asked for is preselected; permissions for all of Kubeify are never part of everything", async ({ page }) => {
  const sent = await answerOauth(page, { client_host: "claude.ai", redirect_host: "claude.ai", redirect_loopback: false, requested_permissions: ["org:read", "deploy:create", "env:read_secret", "org:delete"], requested_instance_permissions: ["instance:keys"] })
  await page.goto(consentPath())
  await expect(page.getByRole("radio", { name: "Choose permissions" })).toBeChecked()
  await expect(page.getByText("This gives access to an app on this computer")).toHaveCount(0)
  await expect(page.getByText("This gives claude.ai access to your Kubeify")).toBeVisible()
  // What shows secrets or covers all of Kubeify is never ticked by a link.
  await expect(page.getByRole("checkbox", { name: "See secret values and credentials" })).not.toBeChecked()
  await expect(page.getByText("“See secret values and credentials”")).toBeVisible()
  await expect(page.getByText("They aren’t ticked")).toBeVisible()
  await expect(page.getByRole("checkbox", { name: "Deploy and redeploy" })).toBeChecked()
  // Deploying is of no use to an app that can't see projects and apps, so those are ticked with it.
  const projects = page.getByRole("checkbox", { name: "See projects and their environments" })
  await expect(projects).toBeChecked()
  await expect(page.getByRole("checkbox", { name: "See apps, databases and their deploys" })).toBeChecked()
  await expect(page.getByText("so they start ticked too")).toBeVisible()
  await projects.click()
  await expect(page.getByText("the app can’t find or change anything in your projects")).toBeVisible()
  await projects.click()
  await expect(page.getByText("so they start ticked too")).toBeVisible()
  // Owner-only permissions aren't offered, and it says something was left out.
  await expect(page.getByRole("checkbox", { name: "Delete the organization and everything in it" })).toHaveCount(0)
  await expect(page.getByText("They are left out.")).toBeVisible()

  // Open already, because the app asked for one of them.
  await expect(page.getByText("“Everything I can do” doesn’t include these.")).toBeVisible()
  await page.setViewportSize({ width: 390, height: 844 })
  await settledPage(page)
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0)
  await expectAccessibleInBothThemes(page)

  await page.getByRole("radio", { name: "Everything I can do" }).click()
  await page.getByRole("button", { name: "Allow access" }).click()
  await expect.poll(() => sent.approved.length).toBe(1)
  expect(sent.approved[0]?.permissions).toContain("env:read_secret")
  expect(sent.approved[0]?.permissions).not.toContain("org:delete")
  expect(sent.approved[0]?.instance_permissions).toEqual([])
})

test("denying goes back to the app without access", async ({ page }) => {
  const sent = await answerOauth(page)
  await page.goto(consentPath())
  await page.getByRole("button", { name: "Deny" }).click()
  await expect(page).toHaveURL(`${callback}?error=access_denied`)
  expect(sent.denied).toEqual([request])
  expect(sent.approved).toEqual([])
})

test("a refused request shows why and offers no way on", async ({ page }) => {
  await answerOauth(page)
  await page.route("**/api/v1/oauth/authorize/check", (route) =>
    route.fulfill({
      status: 422,
      contentType: "application/problem+json",
      body: JSON.stringify({ type: "about:blank", title: "Check your entries", status: 422, code: "invalid_input", detail: "The return address doesn’t belong to this app." }),
    }),
  )
  await page.goto(consentPath())
  await expect(page.getByRole("main").getByRole("alert")).toContainText("The return address doesn’t belong to this app.")
  await expect(page.getByRole("main").getByRole("button")).toHaveCount(0)
  await expect(page.getByRole("main").getByRole("link")).toHaveCount(0)

  await page.goto("/oauth/authorize")
  await expect(page.getByRole("main").getByRole("alert")).toContainText("The link is incomplete.")
})

test("an address that would run code is never opened", async ({ page }) => {
  await answerOauth(page, {}, "javascript:document.title='run'")
  await page.goto(consentPath())
  await page.getByRole("button", { name: "Allow access" }).click()
  await expect(page.getByRole("main").getByRole("alert")).toContainText("because it isn’t safe")
  await expect(page).toHaveTitle(/^Connect an app/)
})

test("enrolling in two-factor sign-in leads back to the request", async ({ page }) => {
  await answerOauth(page)
  await page.route("**/api/v1/auth/session", async (route) => {
    const real = await route.fetch()
    await route.fulfill({ response: real, json: { ...(await real.json()), two_factor_setup_required: true } })
  })
  // The API refuses everything else until then, which must not drop the way back.
  await page.route("**/api/v1/orgs", (route) =>
    route.fulfill({
      status: 403,
      contentType: "application/problem+json",
      body: JSON.stringify({ type: "about:blank", title: "Permission denied", status: 403, code: "permission_denied", reason: "two_factor_setup_required" }),
    }),
  )
  const refused = page.waitForResponse((response) => response.url().endsWith("/api/v1/orgs") && response.status() === 403)
  await page.goto(consentPath())
  await refused
  await expect(page).toHaveURL(/\/account\/security\?required=1&return_to=%2Foauth%2Fauthorize/)
  await page.unroute("**/api/v1/orgs")
  // The owner has a second factor already, so the way back shows right away.
  await page.unroute("**/api/v1/auth/session")
  await page.getByRole("main").getByRole("link", { name: "Continue" }).click()
  await expect(page.getByRole("heading", { level: 1, name: "Let this app use Kubeify?" })).toBeVisible()
  expect([...new URL(page.url()).searchParams]).toEqual(Object.entries(request))
})

test("connected apps are listed apart from API tokens and can be disconnected", async ({ page }) => {
  const app = {
    id: "0193b3f2-0000-7000-8000-00000000a701",
    name: "Claude Code",
    prefix: "oauth",
    permissions: ["org:read", "project:read"],
    instance_permissions: [],
    status: "active",
    expires_at: "2030-01-01T00:00:00Z",
    created_at: "2026-12-01T00:00:00Z",
    last_used_at: null,
    connected_app: { client_id: request.client_id, redirect_host: "localhost" },
  }
  const manual = { ...app, id: "0193b3f2-0000-7000-8000-00000000a702", name: "ci-deploy", prefix: "kbt_abcd1234", connected_app: null }
  await page.route("**/api/v1/me/tokens", (route) => route.fulfill({ json: [app, manual] }))
  await page.route(`**/api/v1/me/tokens/${app.id}`, (route) => {
    app.status = "revoked"
    return route.fulfill({ status: 204 })
  })
  await page.goto("/account/tokens")
  await settledPage(page)
  await expect(page.getByRole("table", { name: "API tokens", exact: true }).getByRole("row")).toHaveCount(2)
  const row = page.getByRole("table", { name: "Connected apps", exact: true }).getByRole("row", { name: /Claude Code/ })
  await expect(row).toContainText("localhost")
  await expect(page.getByRole("region", { name: "Connect an AI assistant" }).locator("code").first()).toHaveText(`${new URL(page.url()).origin}/api/mcp`)
  await expectAccessibleInBothThemes(page)
  await row.getByRole("button", { name: "Disconnect Claude Code" }).click()
  await page.getByRole("alertdialog").getByRole("button", { name: "Disconnect" }).click()
  await expect(row).toContainText("Disconnected")
})

test.describe("signed out", () => {
  test.use({ storageState: { cookies: [], origins: [] } })

  test("signing in comes back with the whole request", async ({ page }, testInfo) => {
    const owner = await Api.as(ownerStatePath, baseURL)
    const org = await defaultOrg(owner)
    const member = await inviteMember(owner, org.id, await roleId(owner, org.id, "viewer"), "consent", testInfo.outputPath("state.json"), baseURL)
    await owner.dispose()

    await answerOauth(page)
    await page.goto(consentPath())
    await expect(page).toHaveURL(/\/login\?return_to=%2Foauth%2Fauthorize/)
    await page.getByLabel("Email").fill(member.email)
    await page.getByLabel("Password").fill(member.password)
    await page.getByRole("button", { name: "Sign in", exact: true }).click()
    await expect(page.getByRole("heading", { level: 1, name: "Let this app use Kubeify?" })).toBeVisible()
    expect([...new URL(page.url()).searchParams]).toEqual(Object.entries(request))
    // Only Kubeify admins are offered permissions for all of Kubeify.
    await page.getByRole("radio", { name: "Choose permissions" }).click()
    await expect(page.getByText("Permissions for all of Kubeify")).toHaveCount(0)

    await page.getByRole("button", { name: "Use another account" }).click()
    await expect(page).toHaveURL(/\/login\?return_to=%2Foauth%2Fauthorize/)
  })

  // The server keeps 4096 characters of the return path through a provider, and none for a second factor.
  test("a request too long for a provider sign-in is kept by the tab", async ({ page }) => {
    await page.route("**/api/v1/auth/providers", async (route) => {
      const real = await route.fetch()
      await route.fulfill({ response: real, json: { ...(await real.json()), providers: [{ slug: "company", name: "Company SSO", kind: "oidc" }] } })
    })
    const starts: { return_to?: string }[] = []
    await page.route("**/api/v1/auth/oauth/company/start", (route) => {
      starts.push(route.request().postDataJSON() as { return_to?: string })
      return route.fulfill({ json: { authorize_url: "/login/mfa" } })
    })
    const path = consentPath({ client_id: `kbd_${"x".repeat(4096)}` })
    await page.goto(path)
    await page.getByRole("button", { name: "Continue with Company SSO" }).click()
    await expect(page.getByRole("heading", { level: 1, name: "Sign-in expired" })).toBeVisible()
    expect(starts).toEqual([{ mode: "login", return_to: "/oauth/authorize" }])
    await expect(page.getByRole("link", { name: "Back to sign in" })).toHaveAttribute("href", `/login?return_to=${encodeURIComponent(path)}`)
  })
})
