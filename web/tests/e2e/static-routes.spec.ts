import { expect, test } from "@playwright/test"
import { hydrated } from "./helpers"
import { installSampleApi, sampleIds } from "./support/sample-api"

// The dashboard is a static build served by kubeify-server (crates/server/src/http/ui.rs): a route with ids
// is built once for the placeholder id "_" and served for every id. These check that the real id is what the
// page uses — on a deep link, after a reload and after client navigation — and that "_" never reaches the API.

const canvas = `/projects/${sampleIds.project}?environment=production`

test("a page with an id works from a deep link, after a reload and through client navigation", async ({ page }) => {
  await installSampleApi(page)
  const placeholderCalls: string[] = []
  page.on("request", (request) => {
    const url = new URL(request.url())
    if (url.pathname.startsWith("/api/") && /\/_(\/|$|\?)/.test(url.pathname)) placeholderCalls.push(url.pathname)
  })
  const tiles = page.locator("[data-node-id]")

  const response = await page.goto(canvas)
  expect(response?.status()).toBe(200)
  await hydrated(page)
  await expect(tiles.first()).toBeAttached()
  await expect(page).toHaveURL(new RegExp(`/projects/${sampleIds.project}\\?`))

  await page.reload()
  await hydrated(page)
  await expect(tiles.first()).toBeAttached()
  await expect(page).toHaveURL(new RegExp(`/projects/${sampleIds.project}\\?`))

  // Client navigation away and back.
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Servers" }).click()
  await expect(page).toHaveURL(/\/servers$/)
  await page.goBack()
  await expect(page).toHaveURL(new RegExp(`/projects/${sampleIds.project}`))
  await expect(tiles.first()).toBeAttached()

  expect(placeholderCalls).toEqual([])
})

test("the server answers id routes, their scripts, the root and unknown paths", async ({ request }) => {
  const page = await request.get(`/projects/${sampleIds.project}/settings`)
  expect(page.status()).toBe(200)
  expect(page.headers()["content-type"]).toContain("text/html")
  expect(page.headers()["cache-control"]).toBe("no-cache")
  const csp = page.headers()["content-security-policy"] ?? ""
  const nonce = /'nonce-([^']+)'/.exec(csp)?.[1]
  expect(nonce).toBeTruthy()
  const html = await page.text()
  expect(html).toContain(`<script nonce="${nonce}"`)
  expect(html).not.toMatch(/<script(?![^>]*nonce=)[\s>]/)

  // The page has its own title before any script runs.
  expect(html).toContain("<title>Project settings · Kubeify</title>")

  const asset = /\/assets\/[^"]+\.js/.exec(html)?.[0]
  expect(asset).toBeTruthy()
  const js = await request.get(asset!)
  expect(js.headers()["cache-control"]).toBe("public, max-age=31536000, immutable")

  // The site's icon, on every page and on "Page not found".
  const icon = /<link rel="icon" type="image\/svg\+xml" href="(\/assets\/[^"]+\.svg)"/.exec(html)?.[1]
  expect(icon).toBeTruthy()
  expect(await (await request.get("/no-such-page")).text()).toContain(`href="${icon}"`)
  const svg = await request.get(icon!)
  expect(svg.headers()["content-type"]).toBe("image/svg+xml")
  expect(svg.headers()["cache-control"]).toBe("public, max-age=31536000, immutable")

  const root = await request.get("/", { maxRedirects: 0 })
  expect(root.status()).toBe(307)
  expect(root.headers()["location"]).toBe("/overview")

  const missing = await request.get("/no-such-page")
  expect(missing.status()).toBe(404)
  expect(await missing.text()).toContain("Page not found")

  const api = await request.get("/api/v1/no-such-route")
  expect(api.status()).toBe(404)
  expect(api.headers()["content-type"]).toContain("application/problem+json")
})
