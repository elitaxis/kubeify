#!/usr/bin/env node
// Splits the Playwright suite (playwright.config.ts) into balanced CI shards.
//
// Why project-aware sharding instead of bare `--shard=i/N`:
// In a single local run, phase-3..phase-9-mobile chain sequentially via
// `dependencies` so they share one Postgres database cleanly. Bare `--shard`
// would pull the entire dependency chain onto every shard. Here, each CI shard
// runs on its own runner with its own throwaway Postgres + kubeify-server:
//   - core-1, core-2: `chromium` split 50/50 via Playwright's `--shard=1/2` and `2/2`
//   - phases-1: phase-3 -> phase-4 -> phase-5 -> phase-6-workloads -> phase-6-clusters
//   - phases-2: phase-8 -> phase-8-selfupdate -> phase-7 -> phase-9 -> phase-9-mobile
// Every shard automatically runs `first-run` (Playwright's setup dependency).
//
// `check` parses playwright.config.ts and fails if any project is missing from
// or duplicated across shards, so newly added projects are never silently skipped.
//
//   node scripts/e2e-shards.mjs names             JSON list of shard names
//   node scripts/e2e-shards.mjs check             verify 100% project coverage
//   node scripts/e2e-shards.mjs commands <shard>  print the command
//   node scripts/e2e-shards.mjs run <shard>       verify and run one shard
import { spawnSync } from "node:child_process"
import { readFileSync } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const webRoot = fileURLToPath(new URL("..", import.meta.url))
const configPath = path.join(webRoot, "playwright.config.ts")

const SETUP_PROJECT = "first-run"

const SHARDS = {
  "core-1": {
    projects: ["chromium"],
    shard: "1/2",
    env: {},
  },
  "core-2": {
    projects: ["chromium"],
    shard: "2/2",
    env: {},
  },
  "phases-1": {
    projects: ["phase-3", "phase-4", "phase-5", "phase-6-workloads", "phase-6-clusters"],
    shard: null,
    env: { E2E_PHASE3_ONLY: "1" },
  },
  "phases-2": {
    projects: ["phase-8", "phase-8-selfupdate", "phase-7", "phase-9", "phase-9-mobile"],
    shard: null,
    env: { E2E_PHASE8_ONLY: "1" },
  },
}

function configuredProjects() {
  const source = readFileSync(configPath, "utf8")
  const start = source.indexOf("projects:")
  if (start < 0) throw new Error("could not find `projects:` in playwright.config.ts")
  const end = source.indexOf("webServer:", start)
  const block = end > start ? source.slice(start, end) : source.slice(start)
  const names = []
  for (const match of block.matchAll(/\bname:\s*"([^"]+)"/g)) {
    names.push(match[1])
  }
  if (names.length === 0) throw new Error("found no projects in playwright.config.ts")
  return names
}

function validate() {
  const configured = configuredProjects()
  const configuredSet = new Set(configured)
  const errors = []

  if (!configuredSet.has(SETUP_PROJECT)) {
    errors.push(`setup project '${SETUP_PROJECT}' not found in playwright.config.ts`)
  }

  const expected = new Set(configured.filter((name) => name !== SETUP_PROJECT))
  const seenWhole = new Map()
  const sharded = new Map()

  for (const [shardName, spec] of Object.entries(SHARDS)) {
    if (spec.projects.length === 0) {
      errors.push(`shard '${shardName}' has no projects`)
      continue
    }
    for (const proj of spec.projects) {
      if (proj === SETUP_PROJECT) {
        errors.push(`shard '${shardName}' must not list setup project '${SETUP_PROJECT}'`)
        continue
      }
      if (!configuredSet.has(proj)) {
        errors.push(`shard '${shardName}' lists unknown project '${proj}'`)
        continue
      }
      if (spec.shard) {
        if (seenWhole.has(proj)) {
          errors.push(`project '${proj}' is both unsharded (${seenWhole.get(proj)}) and sharded (${shardName})`)
        }
        const m = /^(\d+)\/(\d+)$/.exec(spec.shard)
        if (!m) {
          errors.push(`shard '${shardName}' has invalid shard spec '${spec.shard}'`)
          continue
        }
        const index = Number(m[1])
        const total = Number(m[2])
        const list = sharded.get(proj) ?? []
        list.push({ shardName, index, total })
        sharded.set(proj, list)
      } else {
        if (seenWhole.has(proj)) {
          errors.push(`project '${proj}' is assigned to both '${seenWhole.get(proj)}' and '${shardName}'`)
        } else if (sharded.has(proj)) {
          errors.push(`project '${proj}' is both sharded and unsharded (${shardName})`)
        } else {
          seenWhole.set(proj, shardName)
        }
      }
    }
  }

  for (const [proj, entries] of sharded.entries()) {
    const totals = new Set(entries.map((e) => e.total))
    if (totals.size !== 1) {
      errors.push(`sharded project '${proj}' has inconsistent shard totals: ${[...totals].join(", ")}`)
      continue
    }
    const [total] = totals
    const indices = entries.map((e) => e.index).sort((a, b) => a - b)
    const want = Array.from({ length: total }, (_, i) => i + 1)
    if (indices.length !== total || indices.some((v, i) => v !== want[i])) {
      errors.push(`sharded project '${proj}' must cover 1/${total}..${total}/${total}, got [${indices.join(", ")}]`)
    }
  }

  const covered = new Set([...seenWhole.keys(), ...sharded.keys()])
  for (const proj of expected) {
    if (!covered.has(proj)) {
      errors.push(`project '${proj}' from playwright.config.ts is not covered by any shard`)
    }
  }

  if (errors.length > 0) {
    for (const err of errors) console.error(`::error file=web/scripts/e2e-shards.mjs::${err}`)
    process.exit(1)
  }
  return { configured, covered }
}

function buildCommand(shardName) {
  const spec = SHARDS[shardName]
  if (!spec) {
    console.error(`unknown shard '${shardName}'; expected one of ${Object.keys(SHARDS).join(", ")}`)
    process.exit(2)
  }
  const args = ["exec", "playwright", "test"]
  for (const proj of spec.projects) args.push(`--project=${proj}`)
  if (spec.shard) args.push(`--shard=${spec.shard}`)
  return { args, env: spec.env }
}

const [, , command, shard] = process.argv
if (command === "names") {
  console.log(JSON.stringify(Object.keys(SHARDS)))
} else if (command === "check") {
  const { covered } = validate()
  console.log(`ok: ${covered.size} Playwright projects covered across ${Object.keys(SHARDS).length} shards`)
} else if ((command === "commands" || command === "run") && shard) {
  validate()
  const { args, env } = buildCommand(shard)
  const prefix = Object.entries(env)
    .map(([k, v]) => `${k}=${v}`)
    .join(" ")
  const shown = `+ ${prefix ? `${prefix} ` : ""}pnpm ${args.join(" ")}`
  if (command === "commands") {
    console.log(shown)
  } else {
    console.error(shown)
    const result = spawnSync("pnpm", args, {
      cwd: webRoot,
      env: { ...process.env, ...env },
      stdio: "inherit",
    })
    process.exit(result.status ?? 1)
  }
} else {
  console.error("usage: node scripts/e2e-shards.mjs names | check | commands <shard> | run <shard>")
  process.exit(2)
}
