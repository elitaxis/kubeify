#!/usr/bin/env node
// The suite's front door, the way Traefik is in production: one origin on PORT, every request forwarded to
// kubeify-server (E2E_API_PORT), which serves the API and the dashboard (the static export in out/, see
// e2e-backend.mjs). Adds X-Forwarded-For/-Proto like Traefik. GET /__e2e/ready answers here, so Playwright
// can wait for this proxy before its global setup starts the backend.
import http from "node:http"
import net from "node:net"

const port = Number(process.env.PORT ?? 3100)
const apiPort = Number(process.env.E2E_API_PORT ?? 18080)

function forwarded(request) {
  return { ...request.headers, "x-forwarded-for": request.socket.remoteAddress ?? "127.0.0.1", "x-forwarded-proto": "http" }
}

const server = http.createServer((request, response) => {
  if (request.url === "/__e2e/ready") {
    response.writeHead(200, { "content-type": "text/plain" })
    response.end("ok")
    return
  }
  const upstream = http.request(
    { host: "127.0.0.1", port: apiPort, method: request.method, path: request.url, headers: forwarded(request) },
    (reply) => {
      response.writeHead(reply.statusCode ?? 502, reply.headers)
      reply.pipe(response)
    },
  )
  upstream.on("error", () => {
    if (!response.headersSent) response.writeHead(502, { "content-type": "text/plain" })
    response.end("Upstream unavailable")
  })
  request.pipe(upstream)
})
// WebSockets (live logs, deploy events, terminals) upgrade through the same origin, like Traefik.
server.on("upgrade", (request, socket, head) => {
  const upstream = net.connect(apiPort, "127.0.0.1", () => {
    const headers = Object.entries(forwarded(request))
      .map(([name, value]) => `${name}: ${Array.isArray(value) ? value.join(", ") : value}`)
      .join("\r\n")
    upstream.write(`${request.method} ${request.url} HTTP/1.1\r\n${headers}\r\n\r\n`)
    if (head?.length) upstream.write(head)
    upstream.pipe(socket)
    socket.pipe(upstream)
  })
  upstream.on("error", () => socket.destroy())
  socket.on("error", () => upstream.destroy())
})

server.listen(port, "127.0.0.1")
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => server.close(() => process.exit(0)))
