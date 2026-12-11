import { execFileSync, spawn, type ChildProcess } from "node:child_process"
import { createHash, createHmac, randomBytes } from "node:crypto"
import { existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import net from "node:net"
import path from "node:path"
import { docker, repoRoot, runtimeFile, stateDir, type Runtime } from "./runtime"

// Brings up the real runtime for the core-flows suite and returns its teardown:
//   - a throwaway Postgres container,
//   - MinIO (S3) with one bucket, for the backup destination,
//   - a CA and a certificate for 127.0.0.1: the GitHub mock serves HTTPS like GitHub Enterprise and
//     kubeify-server trusts it through SSL_CERT_FILE,
//   - the runtime harness (crates/server/examples/e2e_runtime.rs): kubeify-server, the GitHub mock and,
//     once a spec hands it a join token from the UI, the agent on the local Docker Engine.
// Everything Docker-side is labelled kubeify.test=core-flows and removed again by the teardown.

const API_PORT = Number(process.env.E2E_API_PORT ?? 18280)
const WEB_PORT = Number(process.env.E2E_PORT ?? 3300)
const PG_LOCAL = "postgres:16-alpine"
const PG_MIRROR = "mirror.gcr.io/library/postgres:16-alpine"
// MinIO (community server build), pinned; mirror.gcr.io carries no minio/minio (see crates/server/tests/backups.rs).
const MINIO = "sourcemation/minio@sha256:538065d2dd0ef360fe3f22f25d2384e6bae9075b6d2603cb5587193bd73e6276"
const S3_KEY = "kubeifytest"
const S3_SECRET = "kubeifytest-secret-0451"
const BUCKET = "core-flows"
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

async function waitFor(what: string, timeoutMs: number, check: () => Promise<boolean> | boolean) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (await check()) return
    await sleep(250)
  }
  throw new Error(`timed out waiting for ${what}`)
}

function tryDocker(args: string[]): string | null {
  try {
    return docker(args)
  } catch {
    return null
  }
}

function ensureImage(candidates: string[]): string {
  for (const image of candidates) if (tryDocker(["image", "inspect", image]) !== null) return image
  const image = candidates[candidates.length - 1]!
  execFileSync("docker", ["pull", image], { stdio: "inherit" })
  return image
}

function hostPort(container: string, port: number): number {
  return Number(docker(["port", container, `${port}/tcp`]).split("\n")[0]!.split(":").pop())
}

// A CA and a server certificate for 127.0.0.1/localhost (openssl, like crates/server/tests/github_e2e.rs).
function certificates(dir: string): { cert: string; key: string; bundle: string } {
  mkdirSync(dir, { recursive: true })
  const run = (args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "ignore", "pipe"] })
  run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=kubeify-core-flows-ca", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
  run(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "srv.csr", "-subj", "/CN=127.0.0.1"])
  writeFileSync(path.join(dir, "ext.cnf"), "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
  run(["x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "cert.pem", "-days", "2", "-extfile", "ext.cnf"])
  // The system roots plus the test CA: SSL_CERT_FILE replaces the roots kubeify-server loads.
  const system = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"].find((file) => existsSync(file))
  const bundle = path.join(dir, "bundle.pem")
  writeFileSync(bundle, `${system ? readFileSync(system, "utf8") : ""}\n${readFileSync(path.join(dir, "ca.pem"), "utf8")}`)
  return { cert: path.join(dir, "cert.pem"), key: path.join(dir, "key.pem"), bundle }
}

// S3 `PUT /<bucket>` with AWS Signature V4 (MinIO has no anonymous bucket creation).
async function createBucket(endpoint: string, bucket: string) {
  const host = new URL(endpoint).host
  const now = new Date()
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "")
  const day = amzDate.slice(0, 8)
  const region = "us-east-1"
  const payloadHash = createHash("sha256").update("").digest("hex")
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date"
  const canonical = ["PUT", `/${bucket}`, "", `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`, signedHeaders, payloadHash].join("\n")
  const scope = `${day}/${region}/s3/aws4_request`
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, createHash("sha256").update(canonical).digest("hex")].join("\n")
  const hmac = (key: Buffer | string, data: string) => createHmac("sha256", key).update(data).digest()
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${S3_SECRET}`, day), region), "s3"), "aws4_request")
  const signature = createHmac("sha256", signingKey).update(toSign).digest("hex")
  const response = await fetch(`${endpoint}/${bucket}`, {
    method: "PUT",
    headers: {
      "x-amz-date": amzDate,
      "x-amz-content-sha256": payloadHash,
      authorization: `AWS4-HMAC-SHA256 Credential=${S3_KEY}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
    },
  })
  return response.ok || response.status === 409
}

function harnessBinary(): string {
  if (process.env.KUBEIFY_E2E_RUNTIME_BIN) return process.env.KUBEIFY_E2E_RUNTIME_BIN
  const out = execFileSync("cargo", ["build", "-p", "kubeify-server", "--example", "e2e_runtime", "--message-format=json-render-diagnostics"], {
    cwd: repoRoot,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
    maxBuffer: 512 * 1024 * 1024,
  })
  for (const line of out.split("\n").reverse()) {
    const match = /"executable":"([^"]*e2e_runtime[^"]*)"/.exec(line)
    if (match) return match[1]!
  }
  throw new Error("cargo built no e2e_runtime example")
}

function portFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const server = net.createServer()
    server.once("error", () => resolve(false))
    server.listen(port, "127.0.0.1", () => server.close(() => resolve(true)))
  })
}

const lines = (text: string | null) => (text ?? "").split("\n").map((line) => line.trim()).filter(Boolean)

function removeLabelled(runId: string) {
  for (const id of lines(tryDocker(["ps", "-aq", "--filter", `label=kubeify.test.run=${runId}`]))) tryDocker(["rm", "-f", "-v", id])
}

// Only when the harness did not get to clean up (it crashed or was killed): remove what the agent created
// for this run's organizations and environments, read from the run's database before it goes away.
function fallbackSweep(pgContainer: string) {
  const query = (sql: string) => lines(tryDocker(["exec", pgContainer, "psql", "-U", "kubeify", "-d", "kubeify", "-tAc", sql]))
  const orgs = query("SELECT id FROM orgs")
  const environments = query("SELECT id FROM environments")
  for (const org of orgs) {
    for (const label of [`kubeify.org=${org}`, `kubeify.build-org=${org}`]) {
      for (const id of lines(tryDocker(["ps", "-aq", "--filter", `label=${label}`]))) tryDocker(["rm", "-f", "-v", id])
    }
  }
  for (const name of ["kubeify-edge", "kubeify-probe"]) tryDocker(["rm", "-f", "-v", name])
  for (const org of orgs) for (const id of lines(tryDocker(["network", "ls", "-q", "--filter", `label=kubeify.org=${org}`]))) tryDocker(["network", "rm", id])
  for (const env of environments) for (const id of lines(tryDocker(["volume", "ls", "-q", "--filter", `label=kubeify.environment=${env}`]))) tryDocker(["volume", "rm", "-f", id])
  tryDocker(["network", "rm", "kubeify-edge"])
}

// The agent's edge router is one container per Docker Engine (kubeify-edge). Another run's (or a Rust
// end-to-end test's) would be taken over and then removed by ours: wait for it to go away first.
async function waitForFreeEdge() {
  const busy = () => tryDocker(["ps", "-aq", "--filter", "name=^/kubeify-edge$"])
  if (!busy()) return
  console.log("core-flows: another kubeify-edge is running on this Docker Engine; waiting up to 10 minutes for it to go away")
  await waitFor("the other run's kubeify-edge to go away (remove it if it is a leftover: docker rm -f kubeify-edge)", 600_000, () => !busy())
}

export default async function globalSetup() {
  if (!(await portFree(API_PORT))) throw new Error(`E2E_API_PORT ${API_PORT} is taken; pick another (parallel runs need their own ports)`)
  rmSync(stateDir, { recursive: true, force: true })
  mkdirSync(stateDir, { recursive: true })
  const runId = randomBytes(3).toString("hex")
  const prefix = `kubeify-cf-${runId}`
  const labels = ["--label", "kubeify.test=core-flows", "--label", `kubeify.test.run=${runId}`]
  let child: ChildProcess | null = null

  const pgContainer = `${prefix}-pg`
  const teardown = async () => {
    if (process.env.E2E_KEEP_RUNTIME === "1") return
    let leaks = ""
    if (child && child.exitCode === null && child.signalCode === null) {
      const state = existsSync(runtimeFile) ? (JSON.parse(readFileSync(runtimeFile, "utf8")) as Runtime) : null
      const exited = new Promise<void>((resolve) => child!.once("exit", () => resolve()))
      if (state) await fetch(`${state.controlUrl}/shutdown`, { method: "POST" }).catch(() => child!.kill("SIGTERM"))
      else child.kill("SIGTERM")
      const timeout = sleep(120_000).then(() => "timeout")
      if ((await Promise.race([exited, timeout])) === "timeout") child.kill("SIGKILL")
    }
    if (child && child.exitCode !== 0) fallbackSweep(pgContainer)
    removeLabelled(runId)
    const log = path.join(stateDir, "runtime.log")
    if (existsSync(log)) leaks = readFileSync(log, "utf8").split("\n").filter((line) => line.includes("DOCKER LEAK")).join("\n")
    if (leaks) throw new Error(`the runtime left Docker objects behind:\n${leaks}`)
  }

  try {
    await waitForFreeEdge()

    // Postgres.
    docker(["run", "-d", "--name", pgContainer, ...labels, "-e", "POSTGRES_USER=kubeify", "-e", "POSTGRES_PASSWORD=kubeify-e2e", "-e", "POSTGRES_DB=kubeify", "-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql/data", ensureImage([PG_LOCAL, PG_MIRROR])])
    await waitFor("Postgres", 60_000, () => tryDocker(["exec", pgContainer, "pg_isready", "-U", "kubeify", "-d", "kubeify", "-h", "127.0.0.1"]) !== null)
    const pgPort = hostPort(pgContainer, 5432)

    // MinIO with the backup bucket.
    const minioContainer = `${prefix}-minio`
    docker(["run", "-d", "--name", minioContainer, ...labels, "--user", "0", "-e", `MINIO_ROOT_USER=${S3_KEY}`, "-e", `MINIO_ROOT_PASSWORD=${S3_SECRET}`, "-p", "127.0.0.1::9000", ensureImage([MINIO]), "server", "/data"])
    const minioEndpoint = `http://127.0.0.1:${hostPort(minioContainer, 9000)}`
    await waitFor("MinIO", 60_000, () => createBucket(minioEndpoint, BUCKET).catch(() => false))

    // Secrets and TLS.
    const tls = certificates(path.join(stateDir, "tls"))
    const setupToken = `kubeify_setup_${Array.from(randomBytes(52), (byte) => BASE32[byte % 32]).join("")}`
    const tokenHashFile = path.join(stateDir, "setup-token-hash")
    writeFileSync(tokenHashFile, createHash("sha256").update(setupToken).digest("hex"), { mode: 0o600 })
    const masterKeyFile = path.join(stateDir, "master-key")
    writeFileSync(masterKeyFile, randomBytes(32).toString("base64"), { mode: 0o600 })
    const dataDir = path.join(stateDir, "data")
    mkdirSync(dataDir, { recursive: true })

    const binary = harnessBinary()
    const harnessState = path.join(stateDir, "harness.json")
    const logFile = path.join(stateDir, "runtime.log")
    const out = openSync(logFile, "w")
    // Not detached: the harness reads stdin and shuts down (and cleans up) when this runner goes away.
    // The caller's environment (Docker CLI context, PATH) without its own Kubeify settings.
    const env = { ...process.env }
    for (const name of Object.keys(env)) if (name.startsWith("KUBEIFY_")) delete env[name]
    child = spawn(binary, [], {
      stdio: ["pipe", out, out],
      env: Object.assign(env, {
        SSL_CERT_FILE: tls.bundle,
        E2E_RUNTIME_STATE: harnessState,
        E2E_AGENT_DIR: path.join(stateDir, "agent"),
        E2E_GITHUB_TLS_CERT: tls.cert,
        E2E_GITHUB_TLS_KEY: tls.key,
        KUBEIFY_DATABASE_URL: `postgres://kubeify:kubeify-e2e@127.0.0.1:${pgPort}/kubeify`,
        KUBEIFY_DATABASE_CONNECT_TIMEOUT: "30s",
        KUBEIFY_SERVER_LISTEN: `127.0.0.1:${API_PORT}`,
        KUBEIFY_SERVER_DATA_DIR: dataDir,
        KUBEIFY_SERVER_PUBLIC_BASE_URL: `http://localhost:${WEB_PORT}`,
        KUBEIFY_SERVER_RATE_LIMIT_ENABLED: "false",
        // The dashboard: the static export `pnpm build` wrote (the web server step runs it first).
        KUBEIFY_SERVER_WEB_ROOT: path.join(repoRoot, "web", "out"),
        KUBEIFY_SETUP_TOKEN_HASH_FILE: tokenHashFile,
        KUBEIFY_SECRETS_MASTER_KEY_FILE: masterKeyFile,
        KUBEIFY_AUTH_INSECURE_COOKIES: "true",
        KUBEIFY_AUTH_RATE_LIMIT_PER_MINUTE: "100000",
        KUBEIFY_AUTH_RATE_LIMIT_BURST: "100000",
        KUBEIFY_AUTH_NOTIFY_NEW_SIGN_IN: "false",
        KUBEIFY_AUTH_ARGON2_MEMORY_KIB: "8192",
        KUBEIFY_AUTH_ARGON2_ITERATIONS: "1",
        KUBEIFY_LOG_LEVEL: process.env.KUBEIFY_LOG_LEVEL ?? "info",
        KUBEIFY_TELEMETRY_METRICS: "false",
        // No mesh: the agent runs as a process on this machine, not as a host service.
        KUBEIFY_AGENT_MESH_PROVIDER: "none",
        KUBEIFY_AGENT_HEARTBEAT_INTERVAL: "2s",
        KUBEIFY_AGENT_METRICS_INTERVAL: "10s",
        KUBEIFY_DEPLOY_STATUS_INTERVAL: "2s",
        KUBEIFY_JOBS_MAINTENANCE_INTERVAL: "2s",
        // Never a real CA or release source from tests.
        KUBEIFY_CERTS_ACME_DIRECTORY_URL: "https://127.0.0.1:9/directory",
        KUBEIFY_UPDATES_ENABLED: "false",
        // No image scans after deploys: the agent would pull Trivy and download its ~2 GB database (and leave
        // the kubeify-vulndb volume behind). Scans asked for through the dashboard still run.
        KUBEIFY_DEPLOY_AUTO_IMAGE_SCANS: "false",
      }),
    })
    await waitFor("the runtime harness", 180_000, () => {
      if (child!.exitCode !== null) throw new Error(`the runtime harness exited (${child!.exitCode}); see ${logFile}`)
      return existsSync(harnessState)
    })
    const harness = JSON.parse(readFileSync(harnessState, "utf8")) as { control_url: string; github_web_url: string; edge_web_port: number; edge_websecure_port: number }
    const apiUrl = `http://127.0.0.1:${API_PORT}`
    await waitFor("kubeify-server", 90_000, async () => (await fetch(`${apiUrl}/api/v1/ready`).catch(() => null))?.ok ?? false)

    const state: Runtime = {
      setupToken,
      apiUrl,
      controlUrl: harness.control_url,
      githubWebUrl: harness.github_web_url,
      edgeWebPort: harness.edge_web_port,
      edgeWebsecurePort: harness.edge_websecure_port,
      pgContainer,
      minioContainer,
      minioEndpoint,
      minioBucket: BUCKET,
      minioAccessKey: S3_KEY,
      minioSecretKey: S3_SECRET,
      logFile,
      runId,
    }
    writeFileSync(runtimeFile, JSON.stringify(state, null, 2))
    return teardown
  } catch (error) {
    await teardown().catch(() => undefined)
    throw error
  }
}
