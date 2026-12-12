import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, inviteMember, roleId } from "./support/backend"
import { installSampleApi, sampleIds } from "./support/sample-api"
import { review } from "./support/ui"

test("personal model settings, persistent chats and another member’s read-only view", async ({ page, browser, baseURL }, testInfo) => {
  const owner = Api.forPage(page)
  const org = await defaultOrg(owner)
  const member = await inviteMember(owner, org.id, await roleId(owner, org.id, "maintainer"), "chat", testInfo.outputPath("chat-owner.json"), baseURL!)
  const context = await browser.newContext({ storageState: member.statePath, baseURL })
  try {
    const author = await context.newPage()
    await author.goto("/chat")
    await author.getByRole("button", { name: "Model settings" }).click()
    const dialog = author.getByRole("dialog", { name: "Model settings" })
    await expect(dialog.getByRole("radio", { name: "OpenRouter" })).toBeChecked()
    await dialog.getByLabel("API key").fill("unsaved-key")
    await dialog.getByRole("radio", { name: "OpenAI-compatible endpoint" }).click()
    await expect(dialog.getByLabel("API key")).toHaveValue("")
    await dialog.getByLabel("Base URL").fill(`http://127.0.0.1:${process.env.E2E_PORT ?? 3100}/__e2e/ai/v1`)
    await dialog.getByLabel("Model ID").fill("test-model")
    await dialog.getByLabel("API key").fill("test-provider-key")
    await dialog.getByRole("button", { name: "Save settings" }).click()
    await expect(dialog).toBeHidden()
    await expect(author.getByText("test-model")).toBeVisible()
    const composer = author.getByRole("textbox", { name: "Message" })
    await composer.fill("How is my deployment?")
    await composer.press("Enter")
    const log = author.getByRole("log", { name: "Conversation" })
    await expect(log).toContainText("The deployment looks healthy.")
    await author.getByRole("button", { name: "Model settings" }).click()
    const baseUrl = dialog.getByLabel("Base URL")
    await baseUrl.fill(`${await baseUrl.inputValue()}/`)
    await expect(dialog.getByRole("button", { name: /Replace api key/i })).toBeVisible()
    await dialog.getByRole("button", { name: "Save settings" }).click()
    await expect(dialog).toBeHidden()
    await composer.fill("Check it again.")
    await author.getByRole("button", { name: "Send" }).click()
    await expect(log.getByText("The deployment looks healthy.")).toHaveCount(2)
    await author.reload()
    await expect(log).toContainText("Check it again.")
    await review(author, "ai-chat")
    await author.getByRole("button", { name: "New chat" }).click()
    await expect(log).toHaveCount(0)
    await author.getByRole("button", { name: /How is my deployment/ }).click()
    await expect(log).toContainText("Check it again.")
    await author.getByRole("button", { name: "Model settings" }).click()
    await expect(dialog.getByRole("button", { name: /Replace api key/i })).toBeVisible()
    await expect(dialog.locator('input[type="password"]')).toHaveCount(0)
    await dialog.getByRole("button", { name: "Cancel" }).click()

    await page.goto("/chat")
    await page.getByRole("tab", { name: "Other chats" }).click()
    await expect(page.getByText("Read only · Mo Member")).toBeVisible()
    await expect(page.getByRole("log")).toContainText("Check it again.")
    await expect(page.getByRole("textbox", { name: "Message" })).toHaveCount(0)
    await expect(page.getByRole("button", { name: "Send" })).toHaveCount(0)
    await review(page, "ai-chat-read-only")
    const path = `/orgs/${org.id}/chats`
    const { chats } = await owner.get<{ chats: { id: string; mine: boolean; title: string }[] }>(path)
    const chat = chats.find((item) => !item.mine && item.title === "How is my deployment?")!
    await owner.send("POST", path, { chat_id: chat.id, content: "Reply from someone else" }, 403)
    expect((await owner.get<{ model: string }>("/account/ai")).model).toBe("")
  } finally {
    await context.close()
  }
})

async function proposal(page: Page, operation: "restart" | "deploy") {
  await installSampleApi(page)
  const timestamp = new Date().toISOString()
  const own = { id: "ours", owner_name: "Tomasz Wilk", mine: true, title: `Please ${operation} api`, updated_at: timestamp }
  const other = { ...own, id: "theirs", owner_name: "Ada", mine: false }
  const messages = [
    { role: "user", content: own.title, created_at: timestamp },
    { role: "assistant", content: "Review the proposed action.", created_at: timestamp, action: { operation, resource_id: sampleIds.res.api, resource_name: "api" } },
  ]
  await page.route("**/account/ai", (route) => route.fulfill({ json: { provider: "openrouter", model: "provider/model", has_api_key: true } }))
  await page.route("**/chats", (route) => route.fulfill({ json: { chats: [own, other] } }))
  await page.route("**/chats/*", (route) => route.fulfill({ json: { chat: route.request().url().endsWith(own.id) ? own : other, messages } }))
}

test("a resource operation needs the author’s explicit confirmation", async ({ page }) => {
  await proposal(page, "restart")
  let restarts = 0
  await page.route(`**/resources/${sampleIds.res.api}/restart`, (route) => {
    expect(route.request().postDataJSON().idempotency_key).toBe("chat:ours:1")
    restarts++
    return route.fulfill({ json: { number: 1400 } })
  })
  await page.goto("/chat")
  const reviewAction = page.getByRole("button", { name: "Review restart of api" })
  await reviewAction.click()
  const confirm = page.getByRole("alertdialog", { name: "Restart api?" })
  await expect(confirm).toContainText("production")
  await confirm.getByRole("button", { name: "Cancel" }).click()
  expect(restarts).toBe(0)
  await page.getByRole("tab", { name: "Other chats" }).click()
  await expect(page.getByText("Read only · Ada")).toBeVisible()
  await expect(page.getByText("Proposed restart of api")).toBeVisible()
  await expect(reviewAction).toHaveCount(0)
  await page.getByRole("tab", { name: "My chats" }).click()
  await reviewAction.click()
  await confirm.getByRole("button", { name: "Restart" }).click()
  await expect(page.getByText("Restart requested for api (#1400)")).toBeVisible()
  expect(restarts).toBe(1)
})

test("a proposed deploy shows the dry run and keeps the approval request open", async ({ page }) => {
  await proposal(page, "deploy")
  await page.route(`**/resources/${sampleIds.res.api}/deploy`, (route) => route.fulfill({
    status: 201,
    json: { id: "request-id", number: 12, required_approvals: 1, environment_name: "production", expires_at: new Date(Date.now() + 60_000).toISOString() },
  }))
  await page.goto("/chat")
  await page.getByRole("button", { name: "Review deploy of api" }).click()
  const dialog = page.getByRole("dialog", { name: "Deploy api?" })
  await expect(dialog).toContainText("No configuration changes.")
  const request = page.waitForRequest((req) => req.url().endsWith("/deploy") && req.method() === "POST")
  await dialog.getByRole("button", { name: "Deploy" }).click()
  expect((await request).postDataJSON().idempotency_key).toBe("chat:ours:1")
  await expect(dialog.getByRole("link", { name: "Open request #12" })).toBeVisible()
  await expect(dialog).toContainText("Waiting for approval")
})
