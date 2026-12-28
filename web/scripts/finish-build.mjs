#!/usr/bin/env node
// Runs after `vite build` (see package.json) and writes the pages into out/, rendered by the server bundle:
//  - one file per route (/projects → projects.html), and 404.html, which kubeify-server sends for unknown addresses.
//    kubeify-server redirects `/` itself. A page that doesn't render fails the build.
//  - with the render time that the router writes into every page fixed, so one commit always gives identical files
//    (reproducible images).
import { mkdirSync, readdirSync, writeFileSync } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const at = (file) => fileURLToPath(new URL(file, import.meta.url))
const out = at("../out")

// The id a route with ids is rendered for: kubeify-server serves that page for every real id
// (`PLACEHOLDER` in crates/server/src/http/ui.rs).
const PLACEHOLDER = "_"
const LAYOUT = /(^|\/)(route|__root|_app|_auth|_kit|_mock)\.tsx$/
// Only in builds with KUBEIFY_GALLERY=1 (`GALLERY` in vite.config.ts).
const GALLERY = /^(\[_\]gallery|_kit|_mock)/

// Every page's address, from its route file: _app/resources/$resourceId/logs.tsx is /resources/_/logs.
const addresses = readdirSync(at("../src/routes"), { recursive: true, encoding: "utf8" })
  .map((file) => file.replaceAll("\\", "/"))
  .filter((file) => file.endsWith(".tsx") && file !== "index.tsx" && !LAYOUT.test(file) && (process.env.KUBEIFY_GALLERY === "1" || !GALLERY.test(file)))
  .map((file) => {
    const segments = file.replace(/\.tsx$/, "").split("/").filter((segment) => !segment.startsWith("_") && segment !== "index")
    return `/${segments.map((segment) => (segment.startsWith("$") ? PLACEHOLDER : segment.replace("[_]", "_"))).join("/")}`
  })
  .sort()

// `u` is a route match's update time in the router's dehydrated state: {i:"__root__#",u:1798406676649,s:"success",…}
const RENDER_TIME = /(\{i:"[^"]*",u:)\d{13}(?=[,}])/g

process.env.TSS_PRERENDERING = "true"
const { default: server } = await import("../dist/server/server.js")

async function render(address, file, expected) {
  const response = await server.fetch(new Request(`http://localhost${address}`))
  if (response.status !== expected) throw new Error(`${address}: expected status ${expected}, got ${response.status} ${response.headers.get("location") ?? ""}`)
  const html = await response.text()
  const fixed = html.replace(RENDER_TIME, "$10")
  if (fixed === html) throw new Error(`${address}: found no render time to fix; did the router's dehydrated state change?`)
  mkdirSync(path.dirname(path.join(out, file)), { recursive: true })
  writeFileSync(path.join(out, file), fixed)
}

for (const address of addresses) await render(address, `${address.slice(1)}.html`, 200)
await render("/__not-found", "404.html", 404)
console.log(`rendered ${addresses.length + 1} pages in ${out}`)
process.exit(0)
