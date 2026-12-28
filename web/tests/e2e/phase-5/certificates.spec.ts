import { execFileSync } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { expect, test, type Page } from "@playwright/test"
import { Api, ownerStatePath, unique } from "../support/backend"
import { review, settledPage } from "../support/ui"

// Certificates (Phase 5) against the real API: upload a certificate made with openssl, add a DNS provider, order
// a wildcard (the suite's ACME directory is a closed local port, so the order fails honestly and says why), the
// certificate page, and the instance ACME settings. No CA is ever contacted.
test.describe.configure({ mode: "serial" })

const shots = `${path.resolve(import.meta.dirname, "../../../../docs/screenshots/phase-5")}/`
mkdirSync(shots, { recursive: true })
const baseURL = process.env.E2E_BASE_URL ?? "http://localhost:3100"
const zone = `${unique("certs")}.example.com`

function selfSigned(names: string[], days: number): { chain: string; key: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "kubeify-e2e-cert-"))
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-keyout", path.join(dir, "key.pem"), "-out", path.join(dir, "cert.pem"), "-days", String(days),
    "-subj", `/CN=${names[0]}`, "-addext", `subjectAltName=${names.map((n) => `DNS:${n}`).join(",")}`,
  ], { stdio: "ignore" })
  return { chain: readFileSync(path.join(dir, "cert.pem"), "utf8"), key: readFileSync(path.join(dir, "key.pem"), "utf8") }
}

async function open(page: Page, url: string) {
  await page.goto(url)
  await settledPage(page)
}

test("org certificates: upload, DNS provider, wildcard order and the certificate page", async ({ page }) => {
  await open(page, "/settings/certificates")
  await expect(page.getByRole("heading", { level: 1, name: "Domains and certificates" })).toBeVisible()

  // Upload: a mismatched key is refused with the reason next to the field.
  const shop = selfSigned([`shop.${zone}`, `www.shop.${zone}`], 60)
  const other = selfSigned([`shop.${zone}`], 60)
  // Empty: the empty state offers uploading through its link. The domains suite runs beside this one, and a domain it
  // adds can already have asked for a certificate: then the page head has the button.
  await page.getByRole("button", { name: /^(upload your own|Upload certificate)$/ }).click()
  const upload = page.getByRole("dialog", { name: "Upload a certificate" })
  await upload.getByLabel("Name").fill("Shop")
  await upload.getByLabel("Certificate chain").fill(shop.chain)
  await upload.getByLabel("Private key").fill(other.key)
  await upload.getByRole("button", { name: "Upload certificate" }).click()
  await expect(upload.getByText("The private key doesn’t match the HTTPS certificate. Choose the matching key.")).toBeVisible()
  await upload.getByLabel("Private key").fill(shop.key)
  await upload.getByRole("button", { name: "Upload certificate" }).click()
  await expect(upload).toBeHidden()
  const table = page.getByRole("table", { name: "Certificates" })
  await expect(table.getByRole("row", { name: /Shop/ })).toContainText("Valid")
  await expect(table.getByRole("row", { name: /Shop/ })).toContainText("Uploaded")

  // A DNS provider: the credentials are write-only. Cloudflare isn't a kind here any more (n76: it is a Cloudflare
  // connection, in Cloudflare settings); Route 53 is added without contacting AWS.
  await page.getByRole("region", { name: "DNS providers" }).getByRole("button", { name: "Add DNS provider" }).click()
  const add = page.getByRole("dialog", { name: "Add a DNS provider" })
  await expect(add.getByRole("link", { name: "Connect it in Cloudflare settings" })).toBeVisible()
  await add.getByRole("combobox", { name: "Provider" }).click()
  await expect(page.getByRole("option", { name: "Cloudflare", exact: true })).toHaveCount(0)
  await page.getByRole("option", { name: "Amazon Route 53" }).click()
  await add.getByLabel("Name").fill("Route 53")
  await add.getByLabel("Zones").fill(zone)
  await add.getByLabel("Access key ID").fill("AKIAE2EKEYNOTREAL0000")
  await add.getByLabel("Secret access key").fill("r53-e2e-secret-not-real")
  await add.getByRole("button", { name: "Add provider" }).click()
  await expect(add).toBeHidden()
  const ptable = page.getByRole("table", { name: "DNS providers" })
  await expect(ptable.getByRole("row", { name: /Route 53/ })).toContainText("Amazon Route 53")
  await expect(ptable.getByRole("row", { name: /Route 53/ })).toContainText("Not tested")
  await expect(page.getByText("r53-e2e-secret-not-real")).toHaveCount(0)

  // Order a wildcard: DNS-01 is chosen for it; the closed test CA makes it fail with a reason.
  await page.getByRole("button", { name: "Order certificate" }).first().click()
  const order = page.getByRole("dialog", { name: "Order a certificate" })
  await order.getByLabel("Domain names").fill(`*.${zone}`)
  await order.getByRole("button", { name: "Order certificate" }).click()
  await expect(order).toBeHidden()
  const wildcardRow = table.getByRole("row", { name: new RegExp(`\\*\\.${zone.replace(/\./g, "\\.")}`) })
  await expect(wildcardRow).toContainText("Ordered by you")
  await expect(wildcardRow).toContainText("Couldn’t get a certificate", { timeout: 30_000 })
  await page.reload()
  await settledPage(page)
  await review(page, "certificates", shots)

  // The certificate page: facts, the chain (never the key) and delete.
  await table.getByRole("link", { name: /Shop/ }).click()
  await expect(page.getByRole("heading", { level: 1, name: "Shop" })).toBeVisible()
  await settledPage(page)
  await expect(page.getByText(`shop.${zone}, www.shop.${zone}`).first()).toBeVisible()
  await expect(page.getByText(/-----BEGIN [A-Z ]*PRIVATE KEY-----/)).toHaveCount(0)
  await review(page, "certificate-detail", shots)

  // The failed order explains itself on its page.
  await page.goBack()
  await settledPage(page)
  await table.getByRole("link", { name: new RegExp(`\\*\\.${zone.replace(/\./g, "\\.")}`) }).click()
  await settledPage(page)
  await expect(page.getByText("The last order failed")).toBeVisible()
  await expect(page.getByRole("button", { name: "Retry now" })).toBeVisible()
  await review(page, "certificate-failed", shots)
})

test("instance certificates: ACME settings with write-only EAB, instance certificates", async ({ page }) => {
  await open(page, "/settings/instance/certificates")
  await expect(page.getByRole("heading", { level: 1, name: "Certificates" })).toBeVisible()
  const form = page.getByRole("region", { name: "Certificate provider" })
  await expect(form.getByLabel("ACME directory URL")).toHaveValue("https://127.0.0.1:9/directory")
  await form.getByLabel("ACME directory URL").fill("https://acme.zerossl.com/v2/DV90")
  await form.getByLabel("Contact email").fill("ops@example.com")
  await form.getByRole("button", { name: "Save" }).click()
  await expect(form.getByText("Saved", { exact: true })).toBeVisible()
  // ZeroSSL needs external account binding: the key is write-only once saved.
  await form.getByLabel("EAB key ID").fill("kid-e2e")
  await form.getByLabel("EAB HMAC key").fill("c2VjcmV0LWhtYWMta2V5LXZhbHVl")
  await form.getByRole("button", { name: "Save" }).click()
  await expect(form.getByText("Set")).toBeVisible()
  await expect(page.getByText("c2VjcmV0LWhtYWMta2V5LXZhbHVl")).toHaveCount(0)
  await review(page, "instance-certificates", shots)
  // Put the suite's closed directory back so nothing ever reaches a CA.
  const owner = await Api.as(ownerStatePath, baseURL)
  await owner.send("PUT", "/instance/acme", { directory_url: "https://127.0.0.1:9/directory", auto_issue: true, eab_hmac_key: "" })
  await owner.dispose()
})
