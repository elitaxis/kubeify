import { execFileSync } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { expect } from "@playwright/test"

// The core-flows suite's own state, apart from the main suite's (both can run on one machine).
export const stateDir = path.join(tmpdir(), "kubeify-core-flows")
export const runtimeFile = path.join(stateDir, "runtime.json")
export const ownerStatePath = path.join(stateDir, "owner-state.json")
export const repoRoot = path.resolve(import.meta.dirname, "../../../..")

export const owner = {
  name: "Rune Halvorsen",
  email: "rune@fjordline.example",
  password: "granite lighthouse orchard copper",
  org: "Fjordline",
}

// What global setup started (scripts write it once everything answers).
export interface Runtime {
  setupToken: string
  apiUrl: string
  controlUrl: string
  githubWebUrl: string
  edgeWebPort: number
  edgeWebsecurePort: number
  pgContainer: string
  minioContainer: string
  minioEndpoint: string
  minioBucket: string
  minioAccessKey: string
  minioSecretKey: string
  logFile: string
  runId: string
}

export function runtime(): Runtime {
  if (!existsSync(runtimeFile)) throw new Error(`no runtime state at ${runtimeFile}; global setup did not run`)
  return JSON.parse(readFileSync(runtimeFile, "utf8")) as Runtime
}

// The harness's control API (crates/server/examples/e2e_runtime.rs): the outside world for the specs.
export async function control<T>(method: "GET" | "POST", route: string, body?: unknown): Promise<T> {
  const response = await fetch(`${runtime().controlUrl}${route}`, {
    method,
    headers: body === undefined ? undefined : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await response.text()
  expect(response.ok, `${method} ${route}: ${response.status} ${text}`).toBe(true)
  return (text ? JSON.parse(text) : undefined) as T
}

export function docker(args: string[]): string {
  return execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim()
}

// The running replica container of a resource (the agent labels everything it creates).
export function replicaOf(resourceId: string): string {
  const names = docker(["ps", "--filter", `label=kubeify.resource=${resourceId}`, "--filter", "label=kubeify.role=replica", "--format", "{{.Names}}"])
  return names.split("\n").filter(Boolean)[0] ?? ""
}

// psql inside a one-click Postgres database's container, as its administrator. Over TCP, not the
// Unix socket: on the first start the image's entrypoint runs a temporary init-time server that
// answers on the socket only and then shuts down ("the database system is shutting down"); only the
// final server listens on 127.0.0.1 (the same signal as the database's own pg_isready probe).
export function psql(resourceId: string, statement: string): string {
  const container = replicaOf(resourceId)
  expect(container, `no running container of ${resourceId}`).not.toBe("")
  const command = 'PGPASSWORD="$POSTGRES_PASSWORD" psql -X -h 127.0.0.1 -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "$STATEMENT"'
  return execFileSync("docker", ["exec", "-e", `STATEMENT=${statement}`, container, "sh", "-c", command], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim()
}

// One HTTP request through the edge router's `web` entrypoint, by Host header (no DNS needed).
export async function throughEdge(host: string, pathname = "/"): Promise<{ status: number; body: string }> {
  const { edgeWebPort } = runtime()
  const http = await import("node:http")
  return new Promise((resolve) => {
    const request = http.request({ host: "127.0.0.1", port: edgeWebPort, path: pathname, headers: { host }, timeout: 5_000 }, (response) => {
      let body = ""
      response.setEncoding("utf8")
      response.on("data", (chunk: string) => (body += chunk))
      response.on("end", () => resolve({ status: response.statusCode ?? 0, body }))
    })
    request.on("timeout", () => request.destroy(new Error("timeout")))
    request.on("error", (error) => resolve({ status: 0, body: String(error) }))
    request.end()
  })
}
