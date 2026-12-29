import { expect, test, type Page } from "@playwright/test"
import { Api, defaultOrg, inviteMember, roleId, sql, unique } from "./support/backend"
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
    // A title no other test uses: specs run in parallel in one org, so "Other chats" lists their chats too.
    await composer.fill("How is my deployment (read-only view)?")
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
    await page.getByRole("button", { name: /How is my deployment \(read-only view\)/ }).click()
    await expect(page.getByText("Read only · Mo Member")).toBeVisible()
    await expect(page.getByRole("log")).toContainText("Check it again.")
    await expect(page.getByRole("textbox", { name: "Message" })).toHaveCount(0)
    await expect(page.getByRole("button", { name: "Send" })).toHaveCount(0)
    await review(page, "ai-chat-read-only")
    const path = `/orgs/${org.id}/chats`
    const { chats } = await owner.get<{ chats: { id: string; mine: boolean; title: string }[] }>(path)
    const chat = chats.find((item) => !item.mine && item.title === "How is my deployment (read-only view)?")!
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

test("replies render as safe Markdown with code, an HTML preview, thinking and tool steps", async ({ page, browser, baseURL }, testInfo) => {
  const owner = Api.forPage(page)
  const org = await defaultOrg(owner)
  const member = await inviteMember(owner, org.id, await roleId(owner, org.id, "maintainer"), "chat-md", testInfo.outputPath("chat-md.json"), baseURL!)
  const context = await browser.newContext({ storageState: member.statePath, baseURL })
  await context.grantPermissions(["clipboard-read", "clipboard-write"])
  try {
    const author = await context.newPage()
    await author.goto("/chat")
    await author.getByRole("button", { name: "Model settings" }).click()
    const dialog = author.getByRole("dialog", { name: "Model settings" })
    await dialog.getByRole("radio", { name: "OpenAI-compatible endpoint" }).click()
    await dialog.getByLabel("Base URL").fill(`http://127.0.0.1:${process.env.E2E_PORT ?? 3100}/__e2e/ai/v1`)
    await dialog.getByLabel("Model ID").fill("test-model")
    await dialog.getByLabel("API key").fill("test-provider-key")
    await dialog.getByRole("radio", { name: "Medium" }).click()
    await dialog.getByRole("button", { name: "Save settings" }).click()
    await expect(dialog).toBeHidden()

    const composer = author.getByRole("textbox", { name: "Message" })
    const log = author.getByRole("log", { name: "Conversation" })
    // The thinking level travels with the request and changes from the composer.
    await composer.fill("Which thinking level?")
    await composer.press("Enter")
    await expect(log.getByText("Thinking level:")).toContainText("medium")
    const picker = author.getByRole("button", { name: "Thinking: Medium" })
    await picker.click()
    const saved = author.waitForResponse((res) => res.url().endsWith("/account/ai/thinking") && res.request().method() === "PUT")
    await author.getByRole("menuitemradio", { name: "High" }).click()
    expect((await saved).ok()).toBe(true)
    await expect(author.getByRole("button", { name: "Thinking: High" })).toBeVisible()
    expect((await (await author.request.get("/api/v1/account/ai")).json()).thinking).toBe("high")
    await composer.fill("Which thinking level?")
    await composer.press("Enter")
    await expect(log.getByText("Thinking level:").last()).toContainText("high")
    // A slow thinking save keeps Model settings shut until it lands; a failed one puts back only the
    // level.
    const thinkingRoute = "**/api/v1/account/ai/thinking"
    let land!: () => void
    const held = new Promise<void>((resolve) => { land = resolve })
    await author.route(thinkingRoute, async (route) => { await held; await route.continue() })
    await author.getByRole("button", { name: "Thinking: High" }).click()
    await author.getByRole("menuitemradio", { name: /^Low/ }).click()
    await expect(author.getByRole("button", { name: "Thinking: Low" })).toBeDisabled()
    await expect(author.getByRole("button", { name: "Model settings" })).toBeDisabled()
    land()
    await expect(author.getByRole("button", { name: "Thinking: Low" })).toBeEnabled()
    await expect(author.getByRole("button", { name: "Model settings" })).toBeEnabled()
    await author.unroute(thinkingRoute)
    await author.route(thinkingRoute, (route) => route.fulfill({ status: 500, contentType: "application/json", body: "{}" }))
    await author.getByRole("button", { name: "Thinking: Low" }).click()
    await author.getByRole("menuitemradio", { name: /^Max/ }).click()
    await expect(author.getByRole("button", { name: "Thinking: Low" })).toBeEnabled()
    await author.unroute(thinkingRoute)
    expect((await (await author.request.get("/api/v1/account/ai")).json()).thinking).toBe("low")
    await author.getByRole("button", { name: "Model settings" }).click()
    await expect(author.getByRole("dialog").getByRole("radio", { name: "Low" })).toBeChecked()
    await author.getByRole("dialog").getByRole("button", { name: "Cancel" }).click()

    await composer.fill("Show me some formatting")
    await composer.press("Enter")
    await expect(author.getByRole("heading", { name: "Deployment summary", level: 2 })).toBeVisible()
    // The newest reply ends above the sticky composer, not under it.
    const replyBox = await log.locator(":scope > div:not(:empty)").last().boundingBox()
    const dockBox = await author.locator("form").filter({ has: composer }).boundingBox()
    expect(replyBox!.y + replyBox!.height).toBeLessThanOrEqual(dockBox!.y + 1)
    await expect(log.getByRole("table")).toContainText("running")
    await expect(log.getByRole("checkbox", { name: "Done", exact: true })).toBeChecked()
    // Raw HTML stays text, unsafe links are dropped and images never load.
    await expect(log.getByText("<b>raw html stays text</b>")).toBeVisible()
    await expect(log.locator("b")).toHaveCount(0)
    const docs = log.getByRole("link", { name: "docs" })
    await expect(docs).toHaveAttribute("target", "_blank")
    await expect(docs).toHaveAttribute("rel", "noopener noreferrer nofollow")
    await expect(log.getByRole("link", { name: "bad" })).toHaveCount(0)
    await expect(log.locator("img")).toHaveCount(0)
    await expect(log.getByRole("link", { name: /Image: tracking pixel/ })).toBeVisible()
    // A highlighted block with its language and Copy.
    const bash = log.locator("figure[data-language=bash]")
    await expect(bash.locator(".hljs-built_in, .hljs-string").first()).toBeVisible()
    await bash.getByRole("button", { name: "Copy bash code" }).click()
    await expect(bash.getByRole("button", { name: "Copied" })).toBeVisible()
    expect(await author.evaluate(() => navigator.clipboard.readText())).toBe('echo "hello"')
    // HTML previews in a sandboxed frame with a no-network policy.
    const html = log.locator("figure[data-language=html]").first()
    await html.getByRole("radio", { name: "Preview" }).click()
    const frame = html.locator("iframe")
    await expect(frame).toHaveAttribute("sandbox", "")
    expect(await frame.getAttribute("srcdoc")).toMatch(/^<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src 'none'/)
    // CSS locators inside the frame: its form controls named `getAttribute` (clobbering, on purpose)
    // break Playwright's role queries there.
    const preview = html.frameLocator("iframe")
    await expect(preview.locator("h1", { hasText: "Preview works" })).toBeVisible()
    // Nothing in a preview leads anywhere: the link lost its URL, the refresh is gone, and following
    // the link leaves the preview where it is.
    expect(await preview.locator("a", { hasText: "Leave the preview" }).getAttribute("href")).toBeNull()
    // Even a `#fragment` would load the dashboard's address in the frame, so it goes too.
    expect(await preview.locator("a", { hasText: "Top" }).getAttribute("href")).toBeNull()
    expect(await frame.getAttribute("srcdoc")).not.toContain("refresh")
    for (const name of ["Leave the preview", "Top"]) {
      await preview.locator("a", { hasText: name }).click()
      await author.waitForTimeout(500)
      await expect(preview.locator("h1", { hasText: "Preview works" })).toBeVisible()
    }
    // Form controls named like DOM methods (clobbering) don't break the clean-up.
    await expect(preview.locator('input[name="getAttribute"]')).toHaveCount(1)
    await expect(html).toContainText("scripts, forms, links and network requests are blocked")
    // The note band spans the whole frame (not the prose measure).
    const note = html.locator("p", { hasText: "Preview only" })
    expect((await note.boundingBox())!.width).toBeGreaterThan((await frame.boundingBox())!.width - 2)
    await html.screenshot({ path: testInfo.outputPath("preview-note.png") })
    // Not even SVG animation, an SVG link or a declarative shadow root brings a URL back.
    const content = await (await frame.elementHandle())!.contentFrame()
    expect(await content!.evaluate(() => {
      // Through the prototypes: the preview's `<img name="querySelectorAll">` shadows the document's.
      const find = (selector: string) => [...Document.prototype.querySelectorAll.call(document, selector)]
      const all = find("*")
      const leads = all.filter((el) =>
        Element.prototype.getAttribute.call(el, "href") !== null ||
        Element.prototype.getAttributeNS.call(el, "http://www.w3.org/1999/xlink", "href") !== null)
      return { leads: leads.length, animations: find("set, animate, template").length, shadows: all.filter((el) => el.shadowRoot).length }
    })).toEqual({ leads: 0, animations: 0, shadows: 0 })
    // A frameset document previews as an empty page instead of breaking the chat.
    const frameset = log.locator("figure[data-language=html]").nth(1)
    await frameset.getByRole("radio", { name: "Preview" }).click()
    await expect(frameset.locator("iframe")).toBeVisible()
    // A full document keeps its `<html>` and `<body>` presentation (colors set on `<body>`), not
    // their handlers or URLs, and still passes the stability check.
    const card = log.locator("figure[data-language=html]").nth(2)
    await card.getByRole("radio", { name: "Preview" }).click()
    await expect(card.frameLocator("iframe").locator("p", { hasText: "Dark card" })).toBeVisible()
    const cardFrame = await (await card.locator("iframe").elementHandle())!.contentFrame()
    expect(await cardFrame!.evaluate(() => {
      const style = getComputedStyle(document.body)
      return {
        color: style.color,
        background: style.backgroundColor,
        lang: document.documentElement.lang,
        theme: document.documentElement.className,
        onload: document.body.getAttribute("onload"),
        image: document.body.getAttribute("background"),
      }
    })).toEqual({ color: "rgb(238, 238, 238)", background: "rgb(17, 17, 17)", lang: "en", theme: "themed", onload: null, image: null })
    await expect(log.getByRole("heading", { name: "Deployment summary" })).toBeVisible()
    // Reasoning folds above the answer.
    const thinking = log.getByText("Thinking", { exact: true }).last()
    await thinking.click()
    await expect(log.getByText("The user wants formatting.")).toBeVisible()

    // The first reply used a tool: the step list opens to arguments and the result.
    await composer.fill("How is my deployment?")
    await composer.press("Enter")
    await expect(log.getByText("The deployment looks healthy.")).toBeVisible()
    // Opening the newest reply's steps keeps them where the reader clicked.
    const steps = log.getByText("Used 1 tool")
    const stepsAt = (await steps.boundingBox())!.y
    await steps.click()
    await expect(steps).toBeInViewport()
    expect(Math.abs((await steps.boundingBox())!.y - stepsAt)).toBeLessThan(8)
    const call = log.getByText("Listed resources")
    const callAt = (await call.boundingBox())!.y
    await call.click()
    await author.waitForTimeout(300)
    await expect(call).toBeInViewport()
    expect(Math.abs((await call.boundingBox())!.y - callAt)).toBeLessThan(8)
    await expect(log.getByText('"resources"')).toBeVisible()
    await expect(log).not.toContainText("test-provider-key")
    await review(author, "ai-chat-markdown")
  } finally {
    await context.close()
  }
})

test("the first reply on a fresh page stays above the composer as it grows", async ({ page, browser, baseURL }, testInfo) => {
  const owner = Api.forPage(page)
  const org = await defaultOrg(owner)
  const member = await inviteMember(owner, org.id, await roleId(owner, org.id, "maintainer"), "chat-grow", testInfo.outputPath("chat-grow.json"), baseURL!)
  const api = await Api.as(member.statePath, baseURL!)
  await api.send("PUT", "/account/ai", {
    provider: "openai_compatible", model: "test-model", api_key: "test-provider-key",
    base_url: `http://127.0.0.1:${process.env.E2E_PORT ?? 3100}/__e2e/ai/v1`,
  })
  await api.dispose()
  // A new context: the Markdown and highlighter chunk is not cached, so the reply grows after it arrives.
  // A short window, so the reply is taller than the space above the composer.
  const context = await browser.newContext({ storageState: member.statePath, baseURL, viewport: { width: 1280, height: 520 } })
  try {
    const author = await context.newPage()
    await author.goto("/chat")
    const composer = author.getByRole("textbox", { name: "Message" })
    await composer.fill("Show me a long table")
    await composer.press("Enter")
    const log = author.getByRole("log", { name: "Conversation" })
    await expect(log.getByRole("table")).toBeVisible()
    await author.waitForTimeout(400)
    await expect(log.getByText("End of the table.")).toBeInViewport()
    const ends = async () => {
      const reply = await log.locator(":scope > div:not(:empty)").last().boundingBox()
      const dock = await author.locator("form").filter({ has: composer }).boundingBox()
      expect(reply!.y + reply!.height).toBeLessThanOrEqual(dock!.y + 1)
    }
    await ends()
    // Switching the reply's last block to Preview, at the newest message, keeps the switch where the
    // reader pressed it (the reader's own action, not growth to follow).
    const toggle = log.locator("figure[data-language=html]").getByRole("radio", { name: "Preview" })
    await expect(toggle).toBeInViewport()
    const switchAt = (await toggle.boundingBox())!.y
    await toggle.click()
    await author.waitForTimeout(300)
    expect(Math.abs((await toggle.boundingBox())!.y - switchAt)).toBeLessThan(8)
    await log.locator("figure[data-language=html]").getByRole("radio", { name: "Code" }).click()
    await author.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight))
    await author.waitForTimeout(200)
    // A taller composer (several lines) does not cover it either.
    await composer.fill("one\ntwo\nthree\nfour\nfive\nsix")
    await author.waitForTimeout(300)
    await ends()
  } finally {
    await context.close()
  }
})

test("a reply that cannot be rendered as Markdown leaves the chat usable", async ({ page, browser, baseURL }, testInfo) => {
  const owner = Api.forPage(page)
  const org = await defaultOrg(owner)
  const member = await inviteMember(owner, org.id, await roleId(owner, org.id, "maintainer"), "chat-deep", testInfo.outputPath("chat-deep.json"), baseURL!)
  const api = await Api.as(member.statePath, baseURL!)
  await api.send("PUT", "/account/ai", {
    provider: "openai_compatible", model: "test-model", api_key: "test-provider-key",
    base_url: `http://127.0.0.1:${process.env.E2E_PORT ?? 3100}/__e2e/ai/v1`,
  })
  await api.dispose()
  const context = await browser.newContext({ storageState: member.statePath, baseURL })
  try {
    const author = await context.newPage()
    await author.goto("/chat")
    const composer = author.getByRole("textbox", { name: "Message" })
    const log = author.getByRole("log", { name: "Conversation" })
    await composer.fill("Show me a deep quote")
    await composer.press("Enter")
    // Shown as plain text instead of breaking the screen.
    await expect(log.getByText("too deep", { exact: false })).toBeVisible()
    await composer.fill("Which thinking level?")
    await composer.press("Enter")
    await expect(log.getByText("Thinking level:")).toBeVisible()
    // Opening the conversation again works too (for anyone who can read it).
    await author.reload()
    await expect(log.getByText("Thinking level:")).toBeVisible()
    await expect(composer).toBeEditable()
  } finally {
    await context.close()
  }
})

// The thinking level is the account's: a save started in one organization's chat keeps every organization's composer
// waiting, and its failure is reported only where it started.
test("a thinking save in flight holds the composer across an organization switch", async ({ page, browser, baseURL }, testInfo) => {
  const owner = Api.forPage(page)
  const org = await defaultOrg(owner)
  const member = await inviteMember(owner, org.id, await roleId(owner, org.id, "maintainer"), "chat-orgs", testInfo.outputPath("chat-orgs.json"), baseURL!)
  const second = await owner.send<{ id: string; name: string }>("POST", "/orgs", { name: unique("Chat second") })
  const invite = await owner.send<{ token: string }>("POST", `/orgs/${second.id}/invites`, { email: member.email, role_id: await roleId(owner, second.id, "maintainer"), send_email: false })
  sql(`UPDATE users SET email_verified_at = now() WHERE lower(email) = lower('${member.email}')`)
  const memberApi = await Api.as(member.statePath, baseURL!)
  await memberApi.send("POST", "/me/invites/accept", { token: invite.token })
  await memberApi.dispose()
  const context = await browser.newContext({ storageState: member.statePath, baseURL })
  try {
    const author = await context.newPage()
    await author.goto("/chat")
    await author.getByRole("button", { name: "Model settings" }).click()
    const dialog = author.getByRole("dialog", { name: "Model settings" })
    await dialog.getByRole("radio", { name: "OpenAI-compatible endpoint" }).click()
    await dialog.getByLabel("Base URL").fill(`http://127.0.0.1:${process.env.E2E_PORT ?? 3100}/__e2e/ai/v1`)
    await dialog.getByLabel("Model ID").fill("test-model")
    await dialog.getByLabel("API key").fill("test-provider-key")
    await dialog.getByRole("radio", { name: "Medium" }).click()
    await dialog.getByRole("button", { name: "Save settings" }).click()
    await expect(dialog).toBeHidden()

    const thinkingRoute = "**/api/v1/account/ai/thinking"
    let land!: () => void
    const held = new Promise<void>((resolve) => { land = resolve })
    await author.route(thinkingRoute, async (route) => {
      await held
      await route.fulfill({ status: 500, contentType: "application/json", body: "{}" })
    })
    await author.getByRole("button", { name: "Thinking: Medium" }).click()
    await author.getByRole("menuitemradio", { name: /^High/ }).click()
    await expect(author.getByRole("button", { name: "Thinking: High" })).toBeDisabled()

    // Another organization while the save is in flight: its composer waits too.
    await author.getByRole("button", { name: /Switch organization/ }).click()
    await author.getByRole("menuitem", { name: second.name }).click()
    await expect(author.getByRole("button", { name: `Organization: ${second.name}. Switch organization` })).toBeVisible()
    const composer = author.getByRole("textbox", { name: "Message" })
    await composer.fill("Which thinking level?")
    await expect(author.getByRole("button", { name: "Send" })).toBeDisabled()
    await expect(author.getByRole("button", { name: "Thinking: High" })).toBeDisabled()
    await expect(author.getByRole("button", { name: "Model settings" })).toBeDisabled()

    // It fails: the level goes back, and the failure is not reported in this organization's chat.
    land()
    await expect(author.getByRole("button", { name: "Thinking: Medium" })).toBeEnabled()
    await expect(author.getByRole("button", { name: "Send" })).toBeEnabled()
    await expect(author.getByText("Couldn’t change the thinking level")).toHaveCount(0)
    await author.unroute(thinkingRoute)
    expect((await (await author.request.get("/api/v1/account/ai")).json()).thinking).toBe("medium")
    await composer.press("Enter")
    const log = author.getByRole("log", { name: "Conversation" })
    await expect(log.getByText("Thinking level:")).toContainText("medium")
  } finally {
    await context.close()
  }
})

test("chat draft survives a failed submission and clears on successful retry", async ({ page }) => {
  await installSampleApi(page)
  const chat = { id: "mine", owner_name: "Tomasz", mine: true, title: "sample", updated_at: new Date().toISOString() }
  await page.route("**/account/ai", (route) => route.fulfill({ json: { provider: "openrouter", model: "provider/model", has_api_key: true } }))
  const posts: string[] = []
  await page.route("**/chats", (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { chats: [] } })
    posts.push(route.request().postDataJSON().content)
    if (posts.length === 1) return route.fulfill({ status: 503, json: { title: "Try later", status: 503 } })
    return route.fulfill({ json: { chat, messages: [] } })
  })
  await page.goto("/chat")
  const draft = page.getByRole("textbox", { name: "Message" })
  await draft.fill("hello")
  await draft.press("Enter")
  await expect.poll(() => posts.length).toBe(1)
  await expect(draft).toHaveValue("hello")
  await page.getByRole("button", { name: "Send", exact: true }).click()
  await expect.poll(() => posts.length).toBe(2)
  await expect(draft).toBeEditable()
  await expect(draft).toHaveValue("")
  expect(posts).toEqual(["hello", "hello"])
})
