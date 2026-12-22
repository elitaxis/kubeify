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
  ["color-text", "color-bg", TEXT, "body text"],
  ["color-text", "color-bg-sunken", TEXT, "sidebar, toolbars, approval footer"],
  ["color-text", "color-surface", TEXT, "inputs, buttons, frames, popups"],
  ["color-text", "color-fill-hover", TEXT, "hovered row, highlighted option"],
  ["color-text", "color-fill-current", TEXT, "current navigation and command"],
  ["color-text-2", "color-fill-current", TEXT, "current command hint"],
  ["color-bad", "color-fill-current", UI, "current navigation problem"],
  ["color-warn", "color-fill-current", UI, "current navigation warning"],
  ["color-text", "color-selection", TEXT, "selected text"],
  ["color-text-2", "color-bg", TEXT, "secondary text"],
  ["color-text-2", "color-bg-sunken", TEXT, "secondary text in the sidebar"],
  ["color-text-2", "color-surface", TEXT, "secondary text in frames"],
  ["color-text-2", "color-fill-hover", TEXT, "nav label on hover"],
  ["color-text-3", "color-bg", TEXT, "column headers, timestamps, hints"],
  ["color-text-3", "color-bg-sunken", TEXT, "counts and email in the sidebar"],
  ["color-text-3", "color-surface", TEXT, "placeholders, line numbers"],
  ["color-text-3", "color-fill-hover", TEXT, "count on a hovered nav item"],
  ["color-ink-text", "color-ink", TEXT, "primary button label"],
  ["color-ink-text", "color-ink-hover", TEXT, "primary button label, hover"],
  ["color-danger-text", "color-danger", TEXT, "destructive confirm label"],
  ["color-danger-text", "color-danger-hover", TEXT, "destructive confirm label, hover"],
  ["color-bad-text", "color-bg", TEXT, "error text, danger-secondary button"],
  ["color-bad-text", "color-surface", TEXT, "error text in a dialog or field"],
  ["color-warn-text", "color-bg", TEXT, "high meter reading"],
  ["color-warn-text", "color-surface", TEXT, "warning log line"],
  ["color-ink", "color-bg", UI, "focus ring, current tab and stage marks"],
  ["color-ink", "color-bg-sunken", UI, "focus ring in the sidebar"],
  ["color-control-edge", "color-bg", UI, "text input edge, switch track off"],
  ["color-control-edge", "color-bg-sunken", UI, "log search edge on its toolbar"],
  ["color-control-edge", "color-surface", UI, "input edge inside a dialog"],
  ["color-ok", "color-bg", UI, "dot: healthy"],
  ["color-warn", "color-bg", UI, "dot: warning, meter fill"],
  ["color-bad", "color-bg", UI, "dot: failing"],
  ["color-busy", "color-bg", UI, "dot: in progress, running stage"],
  ["color-ok", "color-bg-sunken", UI, "dot in the sidebar: healthy"],
  ["color-warn", "color-bg-sunken", UI, "dot in the sidebar: warning"],
  ["color-busy", "color-bg-sunken", UI, "dot in the sidebar: in progress"],
  ["color-bad", "color-surface", UI, "dot in a frame: failing"],
  ["color-edge", "color-bg", UI, "canvas edge between tiles"],
  ["color-edge-active", "color-bg", UI, "edge of the open resource"],
  ["color-ok", "color-surface", UI, "dot on a canvas tile: healthy"],
  ["color-warn", "color-surface", UI, "dot on a canvas tile: warning"],
  ["color-busy", "color-surface", UI, "dot and stage bar on a canvas tile: in progress"],
  ["color-ink", "color-surface", UI, "selected tile edge, finished stage bar"],
  // Controls (n90): the button ground, the "pick one" track and its raised choice, disabled and read-only values.
  ["color-text", "color-button", TEXT, "secondary button label"],
  ["color-text-3", "color-button", TEXT, "key hint in a secondary button"],
  ["color-bad-text", "color-button", TEXT, "danger-secondary button label"],
  ["color-text-2", "color-track", TEXT, "segment not chosen"],
  ["color-text-3", "color-track", TEXT, "disabled segment"],
  ["color-text", "color-raised", TEXT, "chosen segment"],
  ["color-control-edge", "color-track", UI, "chosen segment's edge on its track"],
  ["color-control-edge", "color-fill-hover", UI, "unchecked box in a hovered row"],
  ["color-text-2", "color-bg", UI, "field edge and switch track, hover"],
  ["color-text", "color-fill-current", TEXT, "token, pressed segment"],
  ["color-ok", "color-surface", UI, "toast mark: success"],
  ["color-warn", "color-surface", UI, "toast mark: warning"],
  ["color-text-3", "color-surface", UI, "toast mark: info"],
  ["color-text-3", "color-fill-current", UI, "disabled primary or danger label on its fill"],
  ["color-text-3", "color-bg-sunken", TEXT, "disabled field value, disabled switch label"],
  ["color-text-3", "color-surface", TEXT, "disabled secondary or ghost button label"],
  ["color-text-2", "color-bg-sunken", TEXT, "read-only and disabled field value"],
  ["color-text", "color-fill-hover", TEXT, "highlighted option, hovered ghost button"],
  ["color-ink", "color-fill-hover", UI, "focus ring on a hovered row"],
  ["color-ink-text", "color-ink-hover", TEXT, "primary button, pressed"],
  ["color-bad-text", "color-fill-hover", TEXT, "error text over a hovered row"],
  ["color-bad", "color-surface", UI, "invalid field frame"],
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
