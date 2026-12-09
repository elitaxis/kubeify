#!/usr/bin/env node
// Writes .br and .gz copies of the static export's text files (out/), so kubeify-server sends them compressed
// without compressing on every request (crates/server/src/http/ui.rs). Pages (.html) are left out: the server
// adds a per-request nonce to them, so they are compressed on the way out instead.
//   node scripts/precompress.mjs [dir]   (default: out)
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { brotliCompressSync, constants, gzipSync } from "node:zlib"

const root = path.resolve(process.argv[2] ?? fileURLToPath(new URL("../out", import.meta.url)))
const TEXT = new Set([".js", ".mjs", ".css", ".txt", ".json", ".svg", ".map"])
const MIN_BYTES = 1024

let files = 0
let before = 0
let after = 0
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const file = path.join(dir, name)
    const stat = statSync(file)
    if (stat.isDirectory()) walk(file)
    else if (TEXT.has(path.extname(name)) && stat.size >= MIN_BYTES) {
      const data = readFileSync(file)
      const br = brotliCompressSync(data, { params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: data.length } })
      const gz = gzipSync(data, { level: 9 })
      // Only worth keeping when smaller (always, for text this size).
      if (br.length < data.length) writeFileSync(`${file}.br`, br)
      if (gz.length < data.length) writeFileSync(`${file}.gz`, gz)
      files += 1
      before += data.length
      after += br.length
    }
  }
}
walk(root)
console.log(`precompressed ${files} files in ${root}: ${(before / 1024).toFixed(0)} KiB → ${(after / 1024).toFixed(0)} KiB (brotli)`)
