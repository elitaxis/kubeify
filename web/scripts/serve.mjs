#!/usr/bin/env node
// Serves the standalone build the way the container does: static assets copied next to server.js.
import { spawn } from "node:child_process"
import { cpSync, existsSync } from "node:fs"
import { fileURLToPath } from "node:url"

const root = fileURLToPath(new URL("..", import.meta.url))
const standalone = `${root}.next/standalone`

if (!existsSync(`${standalone}/server.js`)) {
  console.error("No standalone build found. Run `pnpm build` first.")
  process.exit(1)
}

cpSync(`${root}.next/static`, `${standalone}/.next/static`, { recursive: true })
if (existsSync(`${root}public`)) cpSync(`${root}public`, `${standalone}/public`, { recursive: true })

const child = spawn(process.execPath, ["server.js"], {
  cwd: standalone,
  stdio: "inherit",
  env: { ...process.env, PORT: process.env.PORT ?? "3000", HOSTNAME: process.env.HOSTNAME ?? "127.0.0.1" },
})
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal))
child.on("exit", (code) => process.exit(code ?? 0))
