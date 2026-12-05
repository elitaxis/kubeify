// Builds the Phase 8 self-update e2e fixture at test time: a release manifest for the next minor version
// after the workspace's (so it is always newer than the server under test) that lists the
// repository's current migrations (plus two probe migrations the spec looks for), signed with a minisign
// key generated here for this run only. The private key never leaves this process (it is not written
// anywhere); the backend trusts the public half as its development key (KUBEIFY_UPDATES_DEV_TRUST_KEY_FILE)
// and the spec uploads the manifest and signature through the UI.
//
// Never the real release key: release signing happens only in the release workflow (docs/release.md).
//
//   node scripts/selfupdate-fixture.mjs <out-dir>   (e2e-backend.mjs calls writeSelfupdateFixture itself)
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto"
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const webRoot = fileURLToPath(new URL("..", import.meta.url))
const repoRoot = path.resolve(webRoot, "..")
const templatePath = path.join(webRoot, "tests/e2e/fixtures/selfupdate/manifest.template.json")
const migrationsDir = path.join(repoRoot, "crates/db/migrations")

// Fixture-only migrations, newer than any real one: the spec checks their phase labels in the plan.
const PROBE_MIGRATIONS = [
  { version: 30000101000001, description: "add update probe", phase: "expand" },
  { version: 30000101000002, description: "drop legacy column", phase: "contract" },
]

/** The next minor version after `[workspace.package] version` in Cargo.toml (the server's version). */
export function fixtureVersion() {
  const cargo = readFileSync(path.join(repoRoot, "Cargo.toml"), "utf8")
  const m = cargo.match(/^\[workspace\.package\][^[]*?^version = "(\d+)\.(\d+)\.\d+"/ms)
  if (!m) throw new Error("no [workspace.package] version in Cargo.toml")
  return `${m[1]}.${Number(m[2]) + 1}.0`
}

/** Phase of a migration: `-- kubeify:phase=contract` in the leading comment block, else expand
 * (the rule of `migration_phase` in crates/release/src/manifest.rs). */
function migrationPhase(sql) {
  for (const line of sql.split("\n")) {
    const t = line.trim()
    if (t !== "" && !t.startsWith("--")) break
    const compact = t.replace(/\s+/g, "")
    if (compact.startsWith("--kubeify:phase=")) return compact.slice("--kubeify:phase=".length)
  }
  return "expand"
}

/** The repository's migrations as `cargo xtask manifest` lists them (`read_migrations`). */
export function currentMigrations() {
  return readdirSync(migrationsDir)
    .filter((name) => name.endsWith(".sql"))
    .map((name) => {
      const stem = name.slice(0, -".sql".length)
      const cut = stem.indexOf("_")
      return {
        version: Number(stem.slice(0, cut)),
        description: stem.slice(cut + 1).replaceAll("_", " "),
        phase: migrationPhase(readFileSync(path.join(migrationsDir, name), "utf8")),
      }
    })
    .filter((m) => Number.isSafeInteger(m.version))
    .sort((a, b) => a.version - b.version)
}

/** A throwaway minisign key pair: the Ed25519 private key object and the public key file text. */
function throwawayKey() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519")
  const keyId = randomBytes(8)
  const raw = publicKey.export({ format: "jwk" }).x
  const pk = Buffer.from(raw, "base64url")
  const pub = Buffer.concat([Buffer.from("Ed"), keyId, pk]).toString("base64")
  const hexId = Buffer.from(keyId).reverse().toString("hex").toUpperCase()
  return { privateKey, keyId, publicFile: `untrusted comment: minisign public key: ${hexId} (e2e throwaway)\n${pub}\n` }
}

/** A prehashed (`ED`) minisign signature of `bytes`, the only kind Kubeify accepts. */
function minisign(privateKey, keyId, bytes, trustedComment) {
  const digest = createHash("blake2b512").update(bytes).digest()
  const sig = sign(null, digest, privateKey)
  const globalSig = sign(null, Buffer.concat([sig, Buffer.from(trustedComment)]), privateKey)
  return [
    "untrusted comment: signature from a throwaway e2e key",
    Buffer.concat([Buffer.from("ED"), keyId, sig]).toString("base64"),
    `trusted comment: ${trustedComment}`,
    globalSig.toString("base64"),
    "",
  ].join("\n")
}

/** Writes manifest.json, manifest.json.minisig and dev-trust.pub into `outDir`; returns their paths. */
export function writeSelfupdateFixture(outDir) {
  mkdirSync(outDir, { recursive: true, mode: 0o700 })
  const template = JSON.parse(readFileSync(templatePath, "utf8"))
  const version = fixtureVersion()
  const manifest = {
    ...template,
    version,
    images: Object.fromEntries(Object.entries(template.images).map(([k, v]) => [k, { ...v, tag: version }])),
    released_at: new Date().toISOString(),
    migrations: [...currentMigrations(), ...PROBE_MIGRATIONS],
  }
  const bytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`)
  const key = throwawayKey()
  const comment = `kubeify-release-manifest version=${manifest.version} channel=${manifest.channel}`
  const files = {
    manifest: path.join(outDir, "manifest.json"),
    signature: path.join(outDir, "manifest.json.minisig"),
    publicKey: path.join(outDir, "dev-trust.pub"),
  }
  writeFileSync(files.manifest, bytes)
  writeFileSync(files.signature, minisign(key.privateKey, key.keyId, bytes, comment))
  writeFileSync(files.publicKey, key.publicFile)
  return files
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const out = process.argv[2]
  if (!out) {
    console.error("usage: node scripts/selfupdate-fixture.mjs <out-dir>")
    process.exit(2)
  }
  console.log(writeSelfupdateFixture(path.resolve(out)))
}
