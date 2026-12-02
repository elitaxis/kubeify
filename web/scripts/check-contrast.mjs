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
  ["color-text", "color-bg", TEXT, "body text on canvas"],
  ["color-text", "color-bg-sunken", TEXT, "nav text on sidebar"],
  ["color-text", "color-surface", TEXT, "text in dialogs and popups"],
  ["color-text", "color-fill-hover", TEXT, "text on hover fill"],
  ["color-text", "color-fill-active", TEXT, "text on pressed fill"],
  ["color-text-muted", "color-bg", TEXT, "secondary text on canvas"],
  ["color-text-muted", "color-bg-sunken", TEXT, "secondary text on sidebar"],
  ["color-text-muted", "color-surface", TEXT, "secondary text in popups"],
  ["color-text-muted", "color-fill-hover", TEXT, "secondary text on hover fill"],
  ["color-accent-text", "color-accent", TEXT, "primary button label"],
  ["color-accent-text", "color-accent-hover", TEXT, "primary button label, hover"],
  ["color-accent-ink", "color-accent-subtle", TEXT, "current nav item / highlighted command"],
  ["color-accent", "color-bg", TEXT, "accent text and links on canvas"],
  ["color-accent", "color-bg", UI, "focus ring on canvas"],
  ["color-accent", "color-bg-sunken", UI, "focus ring on sidebar"],
  ["color-accent", "color-surface", UI, "focus ring in popups"],
  ["color-border-strong", "color-bg", UI, "control edge on canvas"],
  ["color-border-strong", "color-surface", UI, "control edge in popups"],
  ["color-border-strong", "color-bg-sunken", UI, "selected segment edge on sunken track"],
  ["color-success", "color-bg", UI, "status dot: healthy"],
  ["color-warning", "color-bg", UI, "status dot: degraded"],
  ["color-danger", "color-bg", UI, "status dot: failing"],
  ["color-idle", "color-bg", UI, "status dot: idle"],
  ["color-success", "color-bg-sunken", UI, "status dot on sidebar: healthy"],
  ["color-danger", "color-bg-sunken", UI, "status dot on sidebar: failing"],
  ["color-idle", "color-bg-sunken", UI, "status dot on sidebar: idle"],
  ["color-danger", "color-bg", TEXT, "error text on canvas"],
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
