#!/usr/bin/env node
// Runs after `vite build` (see package.json):
//  - writes out/404.html, the page kubeify-server sends with status 404 for unknown addresses. The prerenderer
//    only keeps pages answered with 200, so it is rendered here, by the same server bundle.
//  - fixes the render time that the router writes into every page, so one commit always gives identical files
//    (reproducible images).
import { readdirSync, readFileSync, writeFileSync } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const out = fileURLToPath(new URL("../out", import.meta.url))
const { default: server } = await import("../dist/server/server.js")

const response = await server.fetch(new Request("http://localhost/__not-found"))
if (response.status !== 404) throw new Error(`expected the not-found page with status 404, got ${response.status}`)
writeFileSync(path.join(out, "404.html"), await response.text())

// `u` is a route match's update time in the router's dehydrated state: {i:"__root__#",u:1798406676649,s:"success",…}
const RENDER_TIME = /(\{i:"[^"]*",u:)\d{13}(?=[,}])/g
let pages = 0
for (const file of readdirSync(out, { recursive: true, encoding: "utf8" })) {
  if (!file.endsWith(".html")) continue
  const html = readFileSync(path.join(out, file), "utf8")
  const fixed = html.replace(RENDER_TIME, "$10")
  if (fixed === html) throw new Error(`${file}: found no render time to fix; did the router's dehydrated state change?`)
  writeFileSync(path.join(out, file), fixed)
  pages += 1
}
console.log(`finished ${pages} pages in ${out}`)
process.exit(0)
