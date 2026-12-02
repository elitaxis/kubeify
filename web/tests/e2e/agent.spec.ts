import { expect, test } from "@playwright/test"
import { hydrated } from "./helpers"

interface Entry {
  component: string
  label?: string
  ref: string
  offPage?: boolean
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    const tools = new Map<string, { execute: (input: object) => unknown }>()
    Object.assign(window, { __webmcpTools: tools })
    Object.assign(document, {
      modelContext: {
        registerTool: async (tool: { name: string; execute: (input: object) => unknown }) => {
          tools.set(tool.name, tool)
        },
      },
    })
  })
})

async function callTool(page: import("@playwright/test").Page, name: string, input: object) {
  await page.waitForFunction((tool) => (window as unknown as { __webmcpTools: Map<string, unknown> }).__webmcpTools.has(tool), name)
  return page.evaluate(
    ([tool, args]) =>
      (window as unknown as { __webmcpTools: Map<string, { execute: (input: object) => unknown }> }).__webmcpTools
        .get(tool)!
        .execute(args),
    [name, input] as const,
  )
}

test("an agent can find every control by name and switch the theme", async ({ page }) => {
  await page.goto("/settings")
  await hydrated(page)

  const snapshot = (await callTool(page, "snapshot", {})) as Entry[]
  const entries = snapshot.filter((entry) => !entry.offPage && entry.component !== "more")
  for (const entry of entries) expect(entry.label, `${entry.component} ${entry.ref} has no name`).toBeTruthy()
  const labels = entries.map((entry) => entry.label)
  expect(labels).toContain("Theme")
  expect(labels.some((label) => label?.startsWith("Search or jump to"))).toBe(true)

  const result = (await callTool(page, "act", {
    steps: [{ ref: "Theme", action: "setValue", args: ["Dark"] }],
  })) as { ok: boolean; error?: { message: string } }
  expect(result.ok, result.error?.message).toBe(true)
  await expect(page.locator("html")).toHaveAttribute("data-color-scheme", "dark")
})
