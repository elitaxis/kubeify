#!/usr/bin/env node
import { readFileSync } from "node:fs"
import { fileURLToPath } from "node:url"

const tokensPath = fileURLToPath(new URL("../src/styles/tokens.css", import.meta.url))
const css = readFileSync(tokensPath, "utf8")

const tokens = {}
for (const match of css.matchAll(/--([a-z0-9-]+):\s*light-dark\((#[0-9a-f]{6}),\s*(#[0-9a-f]{6})\)/gi)) {
  tokens[match[1]] = { light: match[2], dark: match[3] }
}

const TEXT = 4.5
const UI = 3

// [foreground, background, minimum, what it is]
const pairs = [
  ["color-text", "color-bg", TEXT, "body text on the sheet"],
  ["color-text", "color-rail", TEXT, "nav text on the rail"],
  ["color-text", "color-rail-hover", TEXT, "nav text on rail hover"],
  ["color-text", "color-bg-sunken", TEXT, "log and code text in wells"],
  ["color-text", "color-surface", TEXT, "text in dialogs, popups and inputs"],
  ["color-text", "color-fill-hover", TEXT, "text on hover fill"],
  ["color-text", "color-fill-active", TEXT, "text on pressed fill"],
  ["color-text", "color-success-subtle", TEXT, "added line in a diff"],
  ["color-text", "color-danger-subtle", TEXT, "removed line in a diff, danger notice"],
  ["color-text", "color-warning-subtle", TEXT, "warning notice text"],
  ["color-text-muted", "color-bg", TEXT, "secondary text on the sheet"],
  ["color-text-muted", "color-rail", TEXT, "secondary text on the rail"],
  ["color-text-muted", "color-bg-sunken", TEXT, "line numbers and timestamps in wells"],
  ["color-text-muted", "color-surface", TEXT, "secondary text in popups"],
  ["color-text-muted", "color-fill-hover", TEXT, "secondary text on hover fill"],
  ["color-text-muted", "color-success-subtle", TEXT, "diff gutter on added line"],
  ["color-text-muted", "color-danger-subtle", TEXT, "diff gutter on removed line"],
  ["color-accent-text", "color-accent", TEXT, "primary button label"],
  ["color-accent-text", "color-accent-hover", TEXT, "primary button label, hover"],
  ["color-accent-ink", "color-accent-subtle", TEXT, "highlighted command, selected row"],
  ["color-accent", "color-bg", TEXT, "links and current nav item on the sheet"],
  ["color-accent", "color-surface", TEXT, "links in popups"],
  ["color-accent", "color-rail", UI, "focus ring and progress symbol on the rail"],
  ["color-accent", "color-bg-sunken", UI, "focus ring in wells"],
  ["color-danger-text", "color-danger", TEXT, "destructive button label"],
  ["color-danger-text", "color-danger-hover", TEXT, "destructive button label, hover"],
  ["color-border-strong", "color-bg", UI, "control edge on the sheet"],
  ["color-border-strong", "color-surface", UI, "control edge in popups"],
  ["color-border-strong", "color-bg-sunken", UI, "selected segment edge on a well"],
  ["color-border-strong", "color-rail", UI, "control edge on the rail"],
  ["color-success", "color-bg", UI, "symbol: healthy"],
  ["color-warning", "color-bg", UI, "symbol: degraded"],
  ["color-danger", "color-bg", UI, "symbol: failing"],
  ["color-idle", "color-bg", UI, "symbol: idle"],
  ["color-success", "color-rail", UI, "symbol on the rail: healthy"],
  ["color-warning", "color-rail", UI, "symbol on the rail: degraded"],
  ["color-danger", "color-rail", UI, "symbol on the rail: failing"],
  ["color-idle", "color-rail", UI, "symbol on the rail: idle"],
  ["color-success", "color-surface", UI, "symbol in popups: healthy"],
  ["color-danger", "color-surface", UI, "symbol in popups: failing"],
  ["color-danger", "color-bg", TEXT, "error text on the sheet"],
  ["color-danger", "color-surface", TEXT, "error text in dialogs"],
  ["color-danger", "color-bg-sunken", TEXT, "error log line"],
  ["color-warning", "color-bg-sunken", TEXT, "warning log line"],
  ["color-success", "color-bg", TEXT, "added count in a diff summary"],
]

function channel(value) {
  const c = value / 255
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
}

function luminance(hex) {
  const n = Number.parseInt(hex.slice(1), 16)
  const r = channel((n >> 16) & 255)
  const g = channel((n >> 8) & 255)
  const b = channel(n & 255)
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

function ratio(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

let failed = 0
const rows = []
for (const theme of ["light", "dark"]) {
  for (const [fg, bg, min, label] of pairs) {
    const a = tokens[fg]?.[theme]
    const b = tokens[bg]?.[theme]
    if (!a || !b) {
      console.error(`Missing token: ${!a ? fg : bg}`)
      process.exit(2)
    }
    const r = ratio(a, b)
    const ok = r >= min
    if (!ok) failed++
    rows.push({ theme, pair: `${fg} on ${bg}`, use: label, colors: `${a} / ${b}`, ratio: r.toFixed(2), min, ok })
  }
}

if (process.argv.includes("--markdown")) {
  console.log("| Theme | Pair | Use | Colors | Ratio | Min | Pass |")
  console.log("|---|---|---|---|---|---|---|")
  for (const r of rows) {
    console.log(`| ${r.theme} | \`${r.pair}\` | ${r.use} | ${r.colors} | ${r.ratio} | ${r.min} | ${r.ok ? "yes" : "**no**"} |`)
  }
} else {
  for (const r of rows) {
    console.log(`${r.ok ? "pass" : "FAIL"}  ${r.theme.padEnd(5)}  ${r.ratio.padStart(5)} >= ${r.min}  ${r.pair}  (${r.use})`)
  }
}

if (failed > 0) {
  console.error(`\n${failed} pair(s) below WCAG AA.`)
  process.exit(1)
}
