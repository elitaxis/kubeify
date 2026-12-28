import { execFileSync } from "node:child_process"
import path from "node:path"

// Starts Postgres and kubeify-server before the web server and the tests.
export default function globalSetup() {
  const script = path.resolve(import.meta.dirname, "../../../scripts/e2e-backend.mjs")
  execFileSync(process.execPath, [script, "start"], { stdio: "inherit", env: process.env })
}
