#!/usr/bin/env node
// Serves the standalone build behind one origin, the way Traefik does in production:
// /api/* goes to kubeify-server, everything else to the Next.js server.
import { spawn } from "node:child_process"
import http from "node:http"
import net from "node:net"
import { fileURLToPath } from "node:url"

const port = Number(process.env.PORT ?? 3100)
const webPort = Number(process.env.E2E_WEB_INTERNAL_PORT ?? port + 1)
const apiPort = Number(process.env.E2E_API_PORT ?? 18080)

const web = spawn(process.execPath, [fileURLToPath(new URL("./serve.mjs", import.meta.url))], {
  stdio: "inherit",
  env: { ...process.env, PORT: String(webPort), HOSTNAME: "127.0.0.1" },
})

function forward(request, response, targetPort) {
  const upstream = http.request(
    {
      host: "127.0.0.1",
      port: targetPort,
      method: request.method,
      path: request.url,
      headers: { ...request.headers, "x-forwarded-for": request.socket.remoteAddress ?? "127.0.0.1", "x-forwarded-proto": "http" },
    },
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
}

const server = http.createServer((request, response) => {
  forward(request, response, request.url?.startsWith("/api/") ? apiPort : webPort)
})
// WebSockets (live logs, deploy events, terminals) upgrade through the same origin, like Traefik.
server.on("upgrade", (request, socket, head) => {
  const targetPort = request.url?.startsWith("/api/") ? apiPort : webPort
  const upstream = net.connect(targetPort, "127.0.0.1", () => {
    const headers = Object.entries({ ...request.headers, "x-forwarded-for": request.socket.remoteAddress ?? "127.0.0.1", "x-forwarded-proto": "http" })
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

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    server.close()
    web.kill(signal)
  })
}
web.on("exit", (code) => process.exit(code ?? 0))
