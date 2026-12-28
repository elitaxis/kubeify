import { expect, test } from "@playwright/test"
import { hydrated } from "./helpers"
import { ada, mockApi, problem } from "./support/mock-api"

// What the server says about a field, in both kinds of form on TanStack Form (src/components/ui/app-form.tsx).

test.use({ storageState: { cookies: [], origins: [] } })

test("in a dialog: an error stays at its field when focus moves on, and unchanged values can be sent again", async ({ page }) => {
  const message = "A project with this short name already exists."
  const api = await mockApi(page, ada, ({ method, path }) => (method === "POST" && path.endsWith("/projects") ? problem(409, "already_exists") : undefined))
  const posts = () => api.calls.filter((call) => call.startsWith("POST /orgs/")).length
  await page.goto("/projects")
  await hydrated(page)
  await page.getByRole("button", { name: "New project" }).first().click()
  const dialog = page.getByRole("dialog", { name: "New project" })
  await dialog.getByLabel("Name", { exact: true }).fill("Taken")
  await dialog.getByRole("button", { name: "Create project" }).click()
  await expect(dialog.getByText(message)).toBeVisible()

  await dialog.getByLabel("Short name").focus()
  await dialog.getByLabel("Description").focus()
  await expect(dialog.getByText(message)).toBeVisible()

  await dialog.getByRole("button", { name: "Create project" }).click()
  await expect.poll(posts).toBe(2)
  await expect(dialog.getByText(message)).toBeVisible()
})

test("on a page: a refused field is said there and not again on the save row, then corrected and saved", async ({ page }) => {
  const bodies: unknown[] = []
  await mockApi(page, ada, ({ method, path, body }) => {
    if (method !== "PUT" || path !== "/instance/mail") return undefined
    bodies.push(body)
    if (bodies.length === 1) return problem(422, "invalid_input", { errors: [{ field: "from_address", code: "invalid", message: "not an address we can send from" }] })
    return { json: { configured: true, provider: "smtp", from_address: "ops@example.com", from_name: null, smtp: { host: "smtp.example.com", port: 587, security: "starttls", username: null, password_set: false } } }
  })
  await page.goto("/settings/instance/mail")
  await hydrated(page)
  await page.getByLabel("From address").fill("  nobody@example.com ")
  await page.getByLabel("Mail server").fill("smtp.example.com")
  await page.getByRole("button", { name: "Save" }).click()
  await expect(page.getByText("Not an address we can send from.")).toHaveCount(1)
  await expect(page.getByText("Saved")).toHaveCount(0)
  await expect(page.getByText(/^Couldn’t save/)).toHaveCount(0)

  await page.getByLabel("From address").fill("ops@example.com")
  await page.getByRole("button", { name: "Save" }).click()
  await expect(page.getByText("Saved").first()).toBeVisible()
  expect(bodies).toHaveLength(2)
  expect(bodies[1]).toEqual({
    provider: "smtp",
    from_address: "ops@example.com",
    from_name: null,
    smtp: { host: "smtp.example.com", port: 587, security: "starttls", username: null },
    resend: null,
  })
})
