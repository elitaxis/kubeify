import { execFileSync } from "node:child_process"
import path from "node:path"

// Stops kubeify-server and removes the Postgres container this run created (by name).
export default function globalTeardown() {
  if (process.env.E2E_KEEP_BACKEND === "1") return
  const script = path.resolve(import.meta.dirname, "../../../scripts/e2e-backend.mjs")
  execFileSync(process.execPath, [script, "stop"], { stdio: "inherit", env: process.env })
}
