#!/usr/bin/env node
// Starts and stops the real backend for the Playwright suite: a throwaway Postgres container
// and `kubeify-server serve` with plain-HTTP development settings.
//   node scripts/e2e-backend.mjs start | stop | status
import { execFileSync, spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { writeSelfupdateFixture } from "./selfupdate-fixture.mjs"

const webRoot = fileURLToPath(new URL("..", import.meta.url))
const repoRoot = path.resolve(webRoot, "..")
export const stateDir = path.join(tmpdir(), "kubeify-web-e2e")
const stateFile = path.join(stateDir, "state.json")

export const CONTAINER = process.env.E2E_PG_CONTAINER ?? "kubeify-web-e2e-pg"
export const API_PORT = Number(process.env.E2E_API_PORT ?? 18080)
const WEB_PORT = Number(process.env.E2E_PORT ?? 3100)
const LOCAL_IMAGE = "postgres:16-alpine"
const MIRROR_IMAGE = "mirror.gcr.io/library/postgres:16-alpine"
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

function docker(args, options = {}) {
  let out
  try {
    out = execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], ...options })
  } catch (error) {
    if (error.code === "ENOENT") throw new Error("docker is not on PATH; the e2e backend runs Postgres in a Docker container")
    const stderr = typeof error.stderr === "string" ? error.stderr.trim() : ""
    throw new Error(`docker ${args.join(" ")} failed (exit ${error.status ?? error.code})${stderr ? `: ${stderr}` : ""}`)
  }
  // With stdio "inherit" (docker pull) there is no captured output.
  return (out ?? "").trim()
}

function containerExists() {
  try {
    return docker(["ps", "-a", "--filter", `name=^/${CONTAINER}$`, "--format", "{{.Names}}"]) === CONTAINER
  } catch {
    return false
  }
}

function pickImage() {
  for (const image of [LOCAL_IMAGE, MIRROR_IMAGE]) {
    try {
      docker(["image", "inspect", image])
      return image
    } catch {
      // not present locally
    }
  }
  // Docker Hub rate-limits this machine; the GCR mirror does not.
  docker(["pull", MIRROR_IMAGE], { stdio: "inherit" })
  return MIRROR_IMAGE
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

async function waitFor(check, what, timeoutMs) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (await check()) return
    await sleep(250)
  }
  throw new Error(`Timed out waiting for ${what}`)
}

function serverBinary() {
  if (process.env.KUBEIFY_SERVER_BIN) return process.env.KUBEIFY_SERVER_BIN
  if (process.env.E2E_SKIP_SERVER_BUILD !== "1") {
    execFileSync("cargo", ["build", "-p", "kubeify-server", "--bin", "kubeify-server"], { cwd: repoRoot, stdio: "inherit" })
  }
  return path.join(repoRoot, "target", "debug", "kubeify-server")
}

export function readState() {
  return existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, "utf8")) : null
}

export async function start() {
  await stop()
  mkdirSync(stateDir, { recursive: true })
  const binary = serverBinary()

  docker([
    "run", "-d", "--name", CONTAINER,
    "-e", "POSTGRES_USER=kubeify", "-e", "POSTGRES_PASSWORD=kubeify-e2e", "-e", "POSTGRES_DB=kubeify",
    "-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql/data",
    pickImage(),
  ])
  await waitFor(() => {
    try {
      docker(["exec", CONTAINER, "pg_isready", "-U", "kubeify", "-d", "kubeify", "-h", "127.0.0.1"])
      return true
    } catch {
      return false
    }
  }, "Postgres", 60_000)

  const pgPort = docker(["port", CONTAINER, "5432/tcp"]).split("\n")[0].split(":").pop()
  const setupToken = `kubeify_setup_${Array.from(randomBytes(52), (byte) => BASE32[byte % 32]).join("")}`
  const dataDir = path.join(stateDir, "data")
  rmSync(dataDir, { recursive: true, force: true })
  mkdirSync(dataDir, { recursive: true })
  const tokenHashFile = path.join(stateDir, "setup-token-hash")
  writeFileSync(tokenHashFile, createHash("sha256").update(setupToken).digest("hex"), { mode: 0o600 })
  const masterKeyFile = path.join(stateDir, "master-key")
  writeFileSync(masterKeyFile, randomBytes(32).toString("base64"), { mode: 0o600 })

  const logFile = path.join(stateDir, "server.log")
  const out = openSync(logFile, "w")
  const env = {
    ...process.env,
    KUBEIFY_DATABASE_URL: `postgres://kubeify:kubeify-e2e@127.0.0.1:${pgPort}/kubeify`,
    KUBEIFY_SERVER_LISTEN: `127.0.0.1:${API_PORT}`,
    KUBEIFY_SERVER_DATA_DIR: dataDir,
    KUBEIFY_SERVER_PUBLIC_BASE_URL: `http://localhost:${WEB_PORT}`,
    // The test proxy also serves a local OpenAI-compatible endpoint.
    // The suite's mock model; a live run against a private endpoint names that one instead.
    KUBEIFY_SERVER_TRUSTED_AI_BASE_URL: process.env.E2E_TRUSTED_AI_BASE_URL ?? `http://127.0.0.1:${WEB_PORT}/__e2e/ai/v1`,
    KUBEIFY_SERVER_RATE_LIMIT_ENABLED: "false",
    // The dashboard: the static export `pnpm build` wrote (Playwright's web server step runs it before this).
    KUBEIFY_SERVER_WEB_ROOT: path.join(webRoot, "out"),
    KUBEIFY_SETUP_TOKEN_HASH_FILE: tokenHashFile,
    KUBEIFY_SECRETS_MASTER_KEY_FILE: masterKeyFile,
    KUBEIFY_AUTH_INSECURE_COOKIES: "true",
    KUBEIFY_AUTH_RATE_LIMIT_PER_MINUTE: "100000",
    KUBEIFY_AUTH_RATE_LIMIT_BURST: "100000",
    KUBEIFY_AUTH_NOTIFY_NEW_SIGN_IN: "false",
    KUBEIFY_AUTH_ARGON2_MEMORY_KIB: "8192",
    KUBEIFY_AUTH_ARGON2_ITERATIONS: "1",
    KUBEIFY_LOG_FORMAT: "pretty",
    KUBEIFY_LOG_LEVEL: "info",
    KUBEIFY_TELEMETRY_METRICS: "false",
    // The installer defaults to the built-in WireGuard mesh; recorded on first start.
    KUBEIFY_AGENT_MESH_PROVIDER: "wireguard",
    // Never a real CA from tests: orders fail fast against a closed local port.
    KUBEIFY_CERTS_ACME_DIRECTORY_URL: "https://127.0.0.1:9/directory",
    // The suite's servers have no agent, so deploy and certificate delivery jobs hold a worker for
    // minutes waiting for one; with the default 4 workers they starved later specs' jobs (a
    // certificate order stayed "Waiting to be issued" behind the phase-4 deploys).
    // (16 stays below the default database pool of 20.)
    KUBEIFY_JOBS_CONCURRENCY: "16",
    // Self-update (Phase 8): no release checks against GitHub from tests; the suite uploads a
    // release signed with a key generated for this run (scripts/selfupdate-fixture.mjs).
    KUBEIFY_UPDATES_ENABLED: process.env.KUBEIFY_UPDATES_ENABLED ?? "false",
    // No image scans after deploys or on schedule (an agent would pull Trivy and download its ~2 GB database).
    // "Scan again" in the dashboard still queues one, which the security spec relies on.
    KUBEIFY_DEPLOY_AUTO_IMAGE_SCANS: process.env.KUBEIFY_DEPLOY_AUTO_IMAGE_SCANS ?? "false",
    // Never Cloudflare's real API from tests (the `/ips` refresh, connection checks).
    KUBEIFY_CLOUDFLARE_API_URL: process.env.KUBEIFY_CLOUDFLARE_API_URL ?? "http://127.0.0.1:9",
    KUBEIFY_UPDATES_DEV_TRUST_KEY_FILE: writeSelfupdateFixture(path.join(stateDir, "selfupdate")).publicKey,
  }
  const child = spawn(binary, ["serve"], { env, detached: true, stdio: ["ignore", out, out] })
  child.unref()

  const state = { pid: child.pid, setupToken, apiUrl: `http://127.0.0.1:${API_PORT}`, logFile }
  writeFileSync(stateFile, JSON.stringify(state, null, 2))

  await waitFor(async () => {
    if (child.exitCode !== null) throw new Error(`kubeify-server exited (${child.exitCode}); see ${logFile}`)
    try {
      const response = await fetch(`${state.apiUrl}/api/v1/ready`)
      return response.ok
    } catch {
      return false
    }
  }, "kubeify-server", 90_000)
  return state
}

export async function stop() {
  const state = readState()
  if (state?.pid) {
    try {
      process.kill(state.pid, "SIGTERM")
      await waitFor(() => {
        try {
          process.kill(state.pid, 0)
          return false
        } catch {
          return true
        }
      }, "kubeify-server to stop", 15_000).catch(() => process.kill(state.pid, "SIGKILL"))
    } catch {
      // already gone
    }
  }
  if (containerExists()) docker(["rm", "-f", CONTAINER])
  rmSync(stateFile, { force: true })
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const command = process.argv[2] ?? "status"
  try {
    if (command === "start") {
      const state = await start()
      console.log(`kubeify-server ready at ${state.apiUrl} (setup token ${state.setupToken}, log ${state.logFile})`)
    } else if (command === "stop") {
      await stop()
      console.log("Stopped.")
    } else {
      console.log(JSON.stringify(readState(), null, 2))
    }
  } catch (error) {
    console.error(`e2e-backend ${command}: ${error instanceof Error ? error.message : error}`)
    process.exit(1)
  }
}
