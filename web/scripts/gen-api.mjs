#!/usr/bin/env node
import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { fileURLToPath } from "node:url"

const spec = process.env.OPENAPI_SPEC ?? fileURLToPath(new URL("../../openapi/openapi.json", import.meta.url))
const out = process.env.OPENAPI_OUT ?? fileURLToPath(new URL("../src/lib/api/schema.ts", import.meta.url))

if (!existsSync(spec)) {
  console.log(`No OpenAPI document at ${spec}; keeping the placeholder types in src/lib/api/schema.ts.`)
  console.log("Generate it from the Rust workspace first, then run `pnpm gen:api` again.")
  process.exit(0)
}

const result = spawnSync("openapi-typescript", [spec, "--output", out, "--root-types", "--enum"], {
  stdio: "inherit",
  shell: process.platform === "win32",
})
process.exit(result.status ?? 1)
