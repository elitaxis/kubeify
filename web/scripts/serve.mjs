#!/usr/bin/env node
// Previews the static export (out/, from `pnpm build`) without kubeify-server: pages and files from out/,
// /api (and its WebSockets) proxied to KUBEIFY_API_URL. Routes with ids are served from their placeholder
// page (out/resources/_.html for /resources/<id>), like the server does. No Content-Security-Policy: in
// production kubeify-server serves out/ itself (crates/server/src/http/ui.rs), with one.
//   PORT=3000 KUBEIFY_API_URL=http://127.0.0.1:8080 pnpm start
import { existsSync, readFileSync, statSync } from "node:fs"
import http from "node:http"
import net from "node:net"
import path from "node:path"
import { fileURLToPath } from "node:url"

const root = fileURLToPath(new URL("../out", import.meta.url))
const port = Number(process.env.PORT ?? 3000)
const api = new URL(process.env.KUBEIFY_API_URL ?? "http://127.0.0.1:8080")
const PLACEHOLDER = "_"
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".txt": "text/plain; charset=utf-8", ".json": "application/json", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".png": "image/png", ".ico": "image/x-icon" }

if (!existsSync(path.join(root, "404.html"))) {
  console.error("No static export found. Run `pnpm build` first.")
  process.exit(1)
}

const isFile = (rel) => existsSync(path.join(root, rel)) && statSync(path.join(root, rel)).isFile()
const isDir = (rel) => existsSync(path.join(root, rel)) && statSync(path.join(root, rel)).isDirectory()

// Each segment as named, else the placeholder (the last one keeps its extension), like the server.
function walk(prefix, segments) {
  const [first, ...rest] = segments
  const join = (name) => (prefix ? `${prefix}/${name}` : name)
  if (!rest.length) {
    if (isFile(join(first))) return join(first)
    const placeholder = join(PLACEHOLDER + path.extname(first))
    return isFile(placeholder) ? placeholder : null
  }
  for (const dir of [join(first), join(PLACEHOLDER)]) if (isDir(dir)) {
    const found = walk(dir, rest)
    if (found) return found
  }
  return null
}

function resolve(pathname) {
  const segments = pathname.split("/").filter(Boolean).map(decodeURIComponent)
  if (!segments.length || segments.some((s) => s === "." || s === ".." || s.includes("/") || s.includes("\\"))) return null
  if (segments[0] === "_next") return isFile(segments.join("/")) ? segments.join("/") : null
  const last = segments.at(-1)
  return walk("", segments) ?? walk("", [...segments.slice(0, -1), `${last}.html`]) ?? walk("", [...segments, "index.html"])
}

const server = http.createServer((request, response) => {
  const url = new URL(request.url ?? "/", "http://localhost")
  if (url.pathname === "/api" || url.pathname.startsWith("/api/")) {
    const upstream = http.request({ host: api.hostname, port: api.port, method: request.method, path: request.url, headers: request.headers }, (reply) => {
      response.writeHead(reply.statusCode ?? 502, reply.headers)
      reply.pipe(response)
    })
    upstream.on("error", () => {
      if (!response.headersSent) response.writeHead(502, { "content-type": "text/plain" })
      response.end("API unavailable")
    })
    request.pipe(upstream)
    return
  }
  if (url.pathname === "/") {
    response.writeHead(307, { location: "/overview" })
    response.end()
    return
  }
  const rel = resolve(url.pathname)
  const file = rel ?? "404.html"
  response.writeHead(rel ? 200 : 404, {
    "content-type": TYPES[path.extname(file)] ?? "application/octet-stream",
    "cache-control": file.startsWith("_next/static/") ? "public, max-age=31536000, immutable" : "no-cache",
  })
  response.end(readFileSync(path.join(root, file)))
})
server.on("upgrade", (request, socket, head) => {
  const upstream = net.connect(Number(api.port || 80), api.hostname, () => {
    const headers = Object.entries(request.headers).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}`).join("\r\n")
    upstream.write(`${request.method} ${request.url} HTTP/1.1\r\n${headers}\r\n\r\n`)
    if (head?.length) upstream.write(head)
    upstream.pipe(socket)
    socket.pipe(upstream)
  })
  upstream.on("error", () => socket.destroy())
  socket.on("error", () => upstream.destroy())
})
server.listen(port, process.env.HOSTNAME ?? "127.0.0.1", () => console.log(`Serving out/ on http://localhost:${port} (API: ${api.origin})`))
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => server.close(() => process.exit(0)))
