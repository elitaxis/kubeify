#!/usr/bin/env node
// The suite's front door, the way Traefik is in production: one origin on PORT, every request forwarded to
// kubeify-server (E2E_API_PORT), which serves the API and the dashboard (the static export in out/, see
// e2e-backend.mjs). Adds X-Forwarded-For/-Proto like Traefik. GET /__e2e/ready answers here, so Playwright
// can wait for this proxy before its global setup starts the backend.
import http from "node:http"
import net from "node:net"

const port = Number(process.env.PORT ?? 3100)

// A reply that exercises the dashboard's Markdown: what the chat spec checks.
const FORMATTED = [
  "## Deployment summary",
  "",
  "- [x] Build passed",
  "- [ ] Health check pending",
  "",
  "| Resource | State |",
  "| --- | --- |",
  "| api | running |",
  "",
  "Restart it with `kubeify restart api`. <b>raw html stays text</b> [docs](https://example.com/docs) [bad](javascript:alert(1))",
  "",
  "![tracking pixel](https://example.com/pixel.png)",
  "",
  "```bash",
  "echo \"hello\"",
  "```",
  "",
  "```html",
  "<meta http-equiv=\"refresh\" content=\"0;url=/settings\"><h1 style=\"color: teal\">Preview works</h1><a href=\"/settings\">Leave the preview</a> <a href=\"#top\">Top</a><script>parent.postMessage(\"escaped\", \"*\")</script><img src=\"https://example.com/x.png\">",
  "<svg width=\"120\" height=\"30\"><a><set attributeName=\"href\" to=\"/settings\"/><text x=\"0\" y=\"20\">SVG link</text></a><a xlink:href=\"/settings\"><text x=\"60\" y=\"20\">Old link</text></a></svg>",
  "<div><template shadowrootmode=\"open\"><a href=\"/settings\">Shadow link</a></template></div>",
  "<pre>\n\nkept as text</pre>",
  "<form><input name=\"getAttribute\"><input name=\"removeAttribute\"><img name=\"querySelectorAll\"><img name=\"body\"></form>",
  "```",
  "",
  "```html",
  "<frameset><frame src=\"/settings\"></frameset>",
  "```",
  "",
  "```html",
  "<!doctype html><html lang=\"en\" class=\"themed\"><head><title>Card</title></head><body style=\"background:#111;color:#eee\" onload=\"parent.postMessage(1, '*')\" background=\"https://example.com/bg.png\"><p>Dark card</p></body></html>",
  "```",
].join("\n")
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
  // Exercise the real server's provider client without external requests or credentials.
  if (request.url === "/__e2e/ai/v1/chat/completions") {
    let body = ""
    request.setEncoding("utf8")
    request.on("data", (chunk) => { body += chunk })
    request.on("end", () => {
      try {
        const { model, messages, tools = [], reasoning_effort: effort } = JSON.parse(body)
        if (request.method !== "POST" || request.headers.authorization !== "Bearer test-provider-key" ||
            request.headers.cookie || model !== "test-model") {
          return response.writeHead(401).end()
        }
        const last = messages.at(-1)
        const message = { role: "assistant" }
        if (last.role === "user" && last.content === "Show me some formatting") {
          message.reasoning = "The user wants formatting. I will use a heading, a table and code."
          message.content = FORMATTED
        } else if (last.role === "user" && last.content === "Show me a deep quote") {
          // Nesting deep enough to overflow the Markdown pipeline's stack.
          message.content = "> ".repeat(4000) + "too deep"
        } else if (last.role === "user" && last.content === "Show me a long table") {
          // Taller once rendered (a table row is taller than its line of Markdown).
          message.content = ["| Resource | State |", "| --- | --- |", ...Array.from({ length: 30 }, (_, i) => `| worker-${i} | running |`), "", "End of the table.", "", "```html", "<h1>Status card</h1>", "```"].join("\n")
        } else if (last.role === "user" && last.content === "Which thinking level?") {
          message.content = `Thinking level: **${effort ?? "off"}**`
        } else if (last.role === "user" && tools.some((tool) => tool.function.name === "list_resources")) {
          message.tool_calls = [{ id: "resources", type: "function", function: { name: "list_resources", arguments: "{}" } }]
        } else if (last.role === "tool" && last.tool_call_id === "resources" && Array.isArray(JSON.parse(last.content).resources)) {
          message.content = "The deployment looks healthy."
        } else {
          return response.writeHead(400).end()
        }
        response.writeHead(200, { "content-type": "application/json" })
        response.end(JSON.stringify({ choices: [{ message }] }))
      } catch {
        response.writeHead(400).end()
      }
    })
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
