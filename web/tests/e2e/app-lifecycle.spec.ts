import { expect, test, type Page } from "@playwright/test"
import { hydrated } from "./helpers"
import { account, ada, bo, held, mockApi, problem, server, type MockApi, type Person, type Reply } from "./support/mock-api"

// What only shows when answers come late or the server changes its mind: sessions (src/lib/session.ts), refreshes
// (src/lib/query-rules.ts) and a tab that outlives a release (src/components/shell/message-page.tsx).

test.use({ storageState: { cookies: [], origins: [] } })

// The server knows the person only once the form is there: found any sooner, the sign-in page's own check would rightly
// skip the form.
const signIn = async (page: Page, api: MockApi, person: Person) => {
  await expect(page.locator("input[name=password]")).toBeVisible()
  api.person = person
  await page.getByLabel("Email").fill("someone@example.com")
  await page.locator("input[name=password]").fill("correct horse")
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
}
const orgName = (page: Page, name: string) => page.getByRole("banner").getByRole("link", { name, exact: true }).last()

test("a deep link survives sign-in, query included", async ({ page }) => {
  const api = await mockApi(page, null)
  await page.goto("/projects/p1/activity?kind=deploy&environment=staging")
  await expect(page).toHaveURL(/\/login\?return_to=%2Fprojects%2Fp1%2Factivity%3Fkind%3Ddeploy%26environment%3Dstaging$/)
  await hydrated(page)
  await signIn(page, api, ada)
  await expect(page).toHaveURL(/\/projects\/p1\/activity\?kind=deploy&environment=staging$/)
})

test("signing in for an invite ends on the invite", async ({ page }) => {
  const api = await mockApi(page, null)
  await page.goto("/invite#token=invite-token")
  await hydrated(page)
  await page.getByRole("link", { name: "Sign in" }).click()
  await expect(page).toHaveURL(/\/login\?return_to=%2Finvite$/)
  await signIn(page, api, ada)
  await expect(page.getByRole("button", { name: "Accept invite" })).toBeVisible()
  await page.waitForTimeout(300)
  await expect(page).toHaveURL(/\/invite$/)
})

test("a session check from before the sign-in doesn't undo it", async ({ page }) => {
  const first = held()
  const api = await mockApi(page, null)
  let checks = 0
  api.handler = async ({ path }) => {
    // Decided signed out, and answered after the sign-in.
    if (path === "/auth/session" && ++checks === 1) await first.wait
    return undefined
  }
  await page.addInitScript(() => sessionStorage.setItem("kubeify-pending-invite", "invite-token"))
  await page.goto("/login?return_to=%2Finvite")
  await hydrated(page)
  await expect(page.getByLabel("Email")).toBeVisible()
  await signIn(page, api, ada)
  await expect(page).toHaveURL(/\/invite$/)
  first.release()
  await expect(page.getByRole("button", { name: "Accept invite" })).toBeVisible()
  await page.waitForTimeout(300)
  await expect(page.getByRole("button", { name: "Accept invite" })).toBeVisible()
})

test("an app's sign-in request survives signing in, and reaches the API as it was sent", async ({ page }) => {
  const api = await mockApi(page, null)
  const request = "/oauth/authorize?client_id=c&redirect_uri=http%3A%2F%2Flocalhost%3A9%2Fcb&response_type=code&scope=a%20b&state=1%2B1%20%26&state=2"
  await page.goto(request)
  await expect(page).toHaveURL(/\/login\?return_to=/)
  expect(new URL(page.url()).searchParams.get("return_to")).toBe(request)
  await hydrated(page)
  let sent: unknown
  api.handler = ({ path, body }) => {
    if (path !== "/oauth/authorize/check") return undefined
    sent = body
    return problem(422, "invalid_input")
  }
  await signIn(page, api, ada)
  await expect(page.getByRole("heading", { name: "Can’t connect this app" })).toBeVisible()
  expect(sent).toMatchObject({ client_id: "c", redirect_uri: "http://localhost:9/cb", response_type: "code", scope: "a b", state: "1+1 &" })
})

test("a session that ends while the app is open leads to sign-in and back", async ({ page }) => {
  const api = await mockApi(page, ada)
  await page.goto("/overview")
  await hydrated(page)
  // Nothing of this page is still on its way.
  await page.waitForLoadState("networkidle")
  let loads = 0
  page.on("load", () => (loads += 1))
  api.person = null
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Backups" }).click()
  await expect(page).toHaveURL(/\/login\?return_to=%2Fbackups/)
  // The same person again: the tab stays as it was, without loading the page anew.
  await signIn(page, api, ada)
  await expect(page).toHaveURL(/\/backups$/)
  await expect(orgName(page, ada.org)).toBeVisible()
  expect(loads).toBe(0)
})

test("a session that ends during a page's first requests isn't missed", async ({ page }) => {
  const api = await mockApi(page, ada)
  // The session is fine when the page asks, and gone for everything after it.
  api.handler = ({ path }) => {
    if (path === "/auth/session") api.person = null
    return undefined
  }
  const code = held()
  let first = true
  await page.route("**/assets/**/*.js", async (route) => {
    // The shell's code comes after its data was refused.
    if (!first && api.calls.includes("GET /orgs")) await code.wait
    first = false
    await route.continue()
  })
  setTimeout(code.release, 1500)
  await page.goto("/servers")
  await expect(page).toHaveURL(/\/login\?return_to=%2Fservers/)
})

test("the next person never sees what the last one read", async ({ page }) => {
  const api = await mockApi(page, ada)
  await page.goto("/overview")
  await hydrated(page)
  await expect(orgName(page, ada.org)).toBeVisible()
  await page.waitForLoadState("networkidle")
  api.person = null
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Backups" }).click()
  await expect(page).toHaveURL(/\/login/)

  const orgs = held()
  api.handler = async ({ path }) => {
    if (path === "/orgs") await orgs.wait
    return undefined
  }
  await signIn(page, api, bo)
  await expect(page).toHaveURL(/\/backups$/)
  await expect.poll(() => api.calls.filter((call) => call === "GET /orgs").length).toBe(2)
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible()
  await expect(page.getByText(ada.org)).toHaveCount(0)
  orgs.release()
  await expect(orgName(page, bo.org)).toBeVisible()
})

test("an answer to the last person doesn't land on the next one's page", async ({ page }) => {
  const api = await mockApi(page, ada)
  const patch = held()
  let answered = false
  api.handler = async ({ method, path }) => {
    if (method !== "PATCH" || path !== "/me") return undefined
    await patch.wait
    answered = true
    return { json: account({ ...ada, name: "Ada L." }) }
  }
  await page.goto("/account")
  await hydrated(page)
  await page.getByRole("textbox", { name: "Name" }).fill("Ada L.")
  await page.getByRole("button", { name: "Save" }).click()
  await expect.poll(() => api.calls.includes("PATCH /me")).toBe(true)

  // Signed out and in as someone else, while that save is still on its way.
  api.person = null
  await page.getByRole("button", { name: /^Account: Ada/ }).first().click()
  await page.getByRole("menuitem", { name: "Sign out" }).click()
  await expect(page).toHaveURL(/\/login/)
  await signIn(page, api, bo)
  await expect(page).toHaveURL(/\/overview$/)
  await page.getByRole("button", { name: /^Account: Bo/ }).first().click()
  await page.getByRole("menuitem", { name: /^Account|^Profile/ }).first().click()
  const name = page.getByRole("textbox", { name: "Name" })
  await expect(name).toHaveValue("Bo")
  patch.release()
  await expect.poll(() => answered).toBe(true)
  await page.waitForTimeout(300)
  await expect(name).toHaveValue("Bo")
  await expect(page.getByText("u1@example.com")).toHaveCount(0)
})

test("someone else signing in from another tab takes over the whole page", async ({ page }) => {
  const api = await mockApi(page, ada)
  const patch = held()
  const saves: unknown[] = []
  api.handler = async ({ method, path, body }) => {
    if (method !== "PATCH" || path !== "/me") return undefined
    if (saves.push(body) > 1) return { json: account({ ...bo, name: "Bo B." }) }
    await patch.wait
    return problem(401, "unauthenticated")
  }
  await page.goto("/account")
  await hydrated(page)
  // Drafts Ada left in the tab, and an invite, which is for whoever opens it.
  await page.evaluate(() => {
    sessionStorage.setItem("kubeify-new-resource-prefill:r1", JSON.stringify({ source: "compose", inline: "services: {}" }))
    sessionStorage.setItem("kubeify-create-pending:r2", "{}")
    sessionStorage.setItem("kubeify-pending-invite", "invite-token")
  })
  const name = page.getByRole("textbox", { name: "Name" })
  await name.fill("Ada L.")
  await page.getByRole("button", { name: "Save" }).click()
  await expect.poll(() => api.calls.includes("PATCH /me")).toBe(true)
  let loads = 0
  page.on("load", () => (loads += 1))
  // The old session ends mid-save, and the browser already has Bo's.
  api.person = bo
  patch.release()
  await expect(name).toHaveValue("Bo")
  await expect(orgName(page, bo.org)).toBeVisible()
  await expect(page.getByText(ada.org)).toHaveCount(0)
  expect(await page.evaluate(() => Object.keys(sessionStorage).filter((key) => key.startsWith("kubeify-")).sort())).toEqual(["kubeify-pending-invite", "kubeify-tab-owner"])
  // Nothing of Ada's save is left waiting: Bo's own goes through.
  await name.fill("Bo B.")
  await page.getByRole("button", { name: "Save" }).click()
  await expect.poll(() => saves).toEqual([{ display_name: "Ada L." }, { display_name: "Bo B." }])
  await expect(page.getByRole("button", { name: "Save" })).toHaveCount(0)
  await expect(name).toHaveValue("Bo B.")
  expect(loads).toBe(1)
})

test("a tab loaded again by someone else holds no drafts of the last person", async ({ page }) => {
  const api = await mockApi(page, ada)
  await page.goto("/overview")
  await hydrated(page)
  await expect(orgName(page, ada.org)).toBeVisible()
  await page.evaluate(() => {
    sessionStorage.setItem("kubeify-new-resource-prefill:r1", JSON.stringify({ source: "compose", inline: "services: {}" }))
    sessionStorage.setItem("someone-elses", "kept")
  })
  const stored = () => page.evaluate(() => [sessionStorage.getItem("kubeify-new-resource-prefill:r1") !== null, sessionStorage.getItem("someone-elses")])
  // The same person loading the page again keeps them.
  await page.reload()
  await expect(orgName(page, ada.org)).toBeVisible()
  expect(await stored()).toEqual([true, "kept"])
  // Bo signed in from another tab before this one was loaded again, so nothing here saw the change.
  api.person = bo
  await page.reload()
  await expect(orgName(page, bo.org)).toBeVisible()
  expect(await stored()).toEqual([false, "kept"])
})

test("a page check overtaken by a later one changes nothing", async ({ page }) => {
  const late = held()
  const api = await mockApi(page, null)
  await page.goto("/forgot-password")
  await hydrated(page)
  let loads = 0
  page.on("load", () => (loads += 1))
  const backToSignIn = page.getByRole("link", { name: "Back to sign in" })
  await backToSignIn.click()
  await expect(page).toHaveURL(/\/login$/)
  await expect.poll(() => api.calls.includes("GET /auth/session")).toBe(true)
  await expect(page.locator("input[name=password]")).toBeVisible()

  // Ada signs in, and the check on the way into the app hangs: the sign-in made one, the app's own is the second.
  let checks = 0
  api.handler = async ({ path }) => {
    if (path === "/auth/session" && ++checks === 2) await late.wait
    return undefined
  }
  await signIn(page, api, ada)
  await expect.poll(() => checks).toBe(2)

  // They give up and go back, their session ends, and Bo signs in.
  api.person = null
  await page.goBack()
  await expect(page).toHaveURL(/\/forgot-password$/)
  await backToSignIn.click()
  await expect.poll(() => checks).toBeGreaterThan(2)
  await expect(page).toHaveURL(/\/login/)
  await signIn(page, api, bo)
  await expect(orgName(page, bo.org)).toBeVisible()

  const asked = () => api.calls.filter((call) => call === "GET /orgs").length
  const before = asked()
  late.release()
  await page.waitForTimeout(300)
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Projects" }).click()
  await expect(page.getByRole("heading", { name: "Projects", level: 1 })).toBeVisible()
  await expect(orgName(page, bo.org)).toBeVisible()
  expect(asked()).toBe(before)
  expect(loads).toBe(0)
})

test("a removed server is gone from the list it leads to, however slow the list is", async ({ page }) => {
  let removed = false
  const list = held()
  await mockApi(page, ada, async ({ method, path }): Promise<Reply | undefined> => {
    if (method === "DELETE" && path === "/servers/s1") {
      removed = true
      return { json: {} }
    }
    if (path === "/servers") {
      if (removed) await list.wait
      return { json: removed ? [server("s2", "ams-2")] : [server("s1", "fra-1"), server("s2", "ams-2")] }
    }
    return path === "/servers/s1" ? { json: server("s1", "fra-1") } : undefined
  })
  await page.goto("/servers/s1/settings")
  await hydrated(page)
  await page.getByRole("button", { name: /^Remove server/ }).click()
  const confirm = page.getByRole("alertdialog")
  await confirm.getByRole("textbox").fill("fra-1")
  await confirm.getByRole("button", { name: /^Remove server/ }).click()
  await expect.poll(() => removed).toBe(true)
  await page.waitForTimeout(300)
  await expect(page).toHaveURL(/\/servers\/s1\/settings$/)
  list.release()
  await expect(page).toHaveURL(/\/servers$/)
  await expect(page.getByRole("main").getByText("ams-2").first()).toBeVisible()
  await expect(page.getByRole("main").getByText("fra-1")).toHaveCount(0)
})

test("a save says so before the page has read again", async ({ page }) => {
  const list = held()
  let saved = false
  await mockApi(page, ada, async ({ method, path }): Promise<Reply | undefined> => {
    if (method === "PATCH" && path === "/servers/s1") {
      saved = true
      return { json: { ...server("s1", "fra-1"), purpose: "builds" } }
    }
    if (path === "/servers") {
      if (saved) await list.wait
      return { json: [server("s1", "fra-1")] }
    }
    return path === "/servers/s1" ? { json: { ...server("s1", "fra-1"), purpose: saved ? "builds" : "apps" } } : undefined
  })
  await page.goto("/servers/s1/settings")
  await hydrated(page)
  const purpose = page.locator("section[aria-labelledby='server-purpose-title']")
  await purpose.getByRole("radio", { name: /build/i }).click()
  await purpose.getByRole("button", { name: "Save" }).click()
  await expect(purpose.getByText("Saved")).toBeVisible()
  list.release()
})

test("a tab from before an update reloads once for a page whose styles are gone", async ({ page }) => {
  await mockApi(page, ada)
  await page.goto("/overview")
  await hydrated(page)
  let loads = 0
  let missing = 0
  page.on("load", () => (loads += 1))
  await page.route("**/assets/**/*.css", (route) => {
    if (loads > 0) return route.continue()
    missing += 1
    return route.fulfill({ status: 404, body: "" })
  })
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Backups" }).click()
  await expect(page.getByRole("heading", { level: 1, name: "Backups" })).toBeVisible()
  expect(missing).toBeGreaterThan(0)
  expect(loads).toBe(1)
})

test("styles that stay missing end on a page with a way out, not in a loop", async ({ page }) => {
  await mockApi(page, ada)
  // By what this page has loaded, not by name: how files are split and called is the bundler's business.
  const had = new Set<string>()
  page.on("response", (response) => {
    if (/\/assets\/.*\.css$/.test(response.url()) && response.ok()) had.add(response.url())
  })
  await page.goto("/overview")
  await hydrated(page)
  await page.waitForLoadState("networkidle")
  let loads = 0
  page.on("load", () => (loads += 1))
  await page.route("**/assets/**/*.css", (route) => (had.has(route.request().url()) ? route.continue() : route.fulfill({ status: 404, body: "" })))
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Backups" }).click()
  await expect(page.getByRole("heading", { name: "This page stopped working" })).toBeVisible()
  // One reload, in case an update moved the files, and no more.
  await page.waitForTimeout(1000)
  expect(loads).toBe(1)
})
