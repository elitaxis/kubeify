import { expect, test, type Page } from "@playwright/test"
import { settledPage } from "./support/ui"

// Settings → Cloudflare (instance) against sample answers for the Cloudflare endpoints: the suite's backend has no
// Cloudflare account. Everything else (session, permissions, navigation) is the real API.

const CONNECTION = "01a2695b-b963-7271-ab90-af0386924e90"
const NAME = "Acme Cloud (instance)"
const LONG =
  "not published yet (Kubeify creates its record already proxied, so the servers' addresses never appear in DNS): Cloudflare must check the servers' certificate for it (SSL Full (strict)), and Kubeify cannot arrange that: the token cannot write Configuration Rules on acme.cloud and the zone's SSL mode is full"

const capability = (key: string, label: string) => ({
  capability: key,
  label,
  permission: "Zone → DNS → Edit",
  unlocks: "DNS records Kubeify creates for your domains",
  status: "granted",
  granted_zones: ["acme.cloud"],
  missing_zones: [],
})

const connections = {
  items: [
    {
      id: CONNECTION,
      org_id: null,
      name: NAME,
      status: "ok",
      status_message: null,
      token_kind: "account",
      token_status: "active",
      token_expires_at: null,
      accounts: [{ id: "3f9c2a7d41e84b6e9a1d5c0b7e2f8a64", name: "Acme Inc" }],
      zones: [
        {
          id: "zone-acme-cloud",
          name: "acme.cloud",
          status: "active",
          paused: false,
          account_id: "3f9c2a7d41e84b6e9a1d5c0b7e2f8a64",
          account_name: "Acme Inc",
          plan: "Free Website",
          capabilities: { dns_records: { grant: "granted" }, ssl_certificates: { grant: "granted" }, config_rules: { grant: "granted" }, zone_settings: { grant: "granted" } },
        },
      ],
      capabilities: [capability("dns_records", "DNS records"), capability("ssl_certificates", "Origin certificates")],
      manage_dns: true,
      migrated_from_dns_provider: false,
      last_check_at: new Date().toISOString(),
    },
  ],
  org_names_unmanaged: [],
}

const managedName = (hostname: string, over: Record<string, unknown>) => ({
  hostname,
  kind: "domain",
  domain_id: null,
  zone: "acme.cloud",
  connection_id: CONNECTION,
  state: "ok",
  detail: null,
  proxied: true,
  proxied_live: true,
  certificate: "origin_ca",
  ssl_strict_rule: true,
  authenticated_origin_pulls: true,
  origin_pull_certificate: "own",
  warning: null,
  records: [{ id: `r-${hostname}`, type: "A", content: "203.0.113.10", proxied: true }],
  conflicts: [],
  synced_at: new Date().toISOString(),
  adopted_dns_only: false,
  wildcard_overlap: [],
  wildcard_approved: [],
  trust_conflict: null,
  foreign_origin_pull_certificate: null,
  ...over,
})

const dns = {
  panel: "auto",
  ingress: "auto",
  base: "auto",
  names: [
    managedName("kubeify-saas-fallback-8695fabb15.customer-domains-of-a-long-zone-name.acme.cloud", {
      kind: "fallback",
      state: "blocked",
      proxied_live: false,
      records: [],
      detail: LONG,
    }),
    managedName("api.acme.cloud", {
      state: "conflict",
      proxied_live: false,
      records: [],
      conflicts: [{ id: "x1", type: "CNAME", content: "a-very-long-target-name-somewhere-else.hosting-provider.example.net", proxied: false }],
      detail: `api.acme.cloud already has records Kubeify did not create (CNAME a-very-long-target-name-somewhere-else.hosting-provider.example.net); ${LONG}`,
    }),
  ],
  zones: [
    {
      zone: "acme.cloud",
      zone_id: "zone-acme-cloud",
      connection_id: CONNECTION,
      authenticated_origin_pulls: "on",
      origin_pull_certificate: "own",
      authenticated_origin_pulls_detail: null,
      ssl_mode: "full",
      ssl_rules: "missing_permission",
      ssl_rules_detail: LONG,
      ssl_rule_hosts: [],
      ssl_rules_verified_at: null,
      ssl_overrides: "none",
      zone_status: "active",
      strict_blocked: false,
    },
  ],
  fallback_reviews: [],
}

const IN_USE = [
  { id: "01a2695b-b963-7271-ab90-af0386924e91", name: "storefront" },
  { id: "01a2695b-b963-7271-ab90-af0386924e92", name: "checkout-api" },
]

async function sampleCloudflare(page: Page, deletes: unknown[], refusal: "objects" | "in_use" = "objects") {
  await page.route("**/api/v1/instance/cloudflare-connections", (route) =>
    route.request().method() === "GET" ? route.fulfill({ json: connections }) : route.continue(),
  )
  await page.route("**/api/v1/instance/cloudflare/dns", (route) => (route.request().method() === "GET" ? route.fulfill({ json: dns }) : route.continue()))
  await page.route(`**/api/v1/cloudflare-connections/${CONNECTION}`, async (route) => {
    if (route.request().method() !== "DELETE") return route.continue()
    const body = route.request().postDataJSON() as { leave_at_cloudflare?: boolean }
    deletes.push(body)
    if (refusal === "in_use")
      return route.fulfill({
        status: 409,
        contentType: "application/problem+json",
        json: {
          type: "about:blank",
          title: "Conflict",
          status: 409,
          code: "conflict",
          reason: "customer_domains_in_use",
          detail: "Customer domains use this connection in storefront and checkout-api. Turn customer domains off there first.",
          resources: IN_USE,
        },
      })
    if (body.leave_at_cloudflare) return route.fulfill({ status: 204 })
    return route.fulfill({
      status: 409,
      contentType: "application/problem+json",
      json: {
        type: "about:blank",
        title: "Conflict",
        status: 409,
        code: "conflict",
        reason: "cloudflare_objects",
        detail:
          "Kubeify still keeps DNS records of panel.acme.cloud; SSL rules or origin-pull certificates in acme.cloud; Origin CA certificates for panel.acme.cloud; zone settings it turned on (tls_client_auth in acme.cloud; turned back off once no name needs them) at Cloudflare through this connection. Wait a minute for Kubeify to clean up (remove the domains first, or turn off DNS management to keep the records as yours), or delete anyway to leave all of it at Cloudflare as it is",
        left_at_cloudflare: {
          dns_records: [{ hostname: "panel.acme.cloud", zone_id: "zone-acme-cloud", record_ids: ["r1"] }],
          released_names: [],
          zones: [{ zone_id: "zone-acme-cloud", zone_name: "acme.cloud", rule_ids: ["rule1"], client_certificate_ids: [] }],
          origin_ca_certificates: [{ name: "panel.acme.cloud", cloudflare_id: "c1" }],
          zone_settings: [{ zone_id: "zone-acme-cloud", zone_name: "acme.cloud", setting: "tls_client_auth", value_before: "off" }],
          customer_domain_zones: [],
          customer_domain_ssl_rules: [],
          custom_hostnames: [],
        },
      },
    })
  })
}

test("a refused disconnect offers Disconnect anyway, listing what stays at Cloudflare", async ({ page }) => {
  const deletes: unknown[] = []
  await sampleCloudflare(page, deletes)
  await page.goto("/settings/instance/cloudflare")
  await settledPage(page)
  await page.getByRole("button", { name: `Actions for ${NAME}`, exact: true }).click()
  await page.getByRole("menuitem", { name: "Disconnect" }).click()
  const first = page.getByRole("alertdialog", { name: `Disconnect ${NAME}?` })
  await first.getByRole("textbox").fill(NAME)
  await first.getByRole("button", { name: "Disconnect", exact: true }).click()

  // The second step stays open after the first one closes (it used to close with it).
  const anyway = page.getByRole("alertdialog", { name: `Disconnect ${NAME} anyway?` })
  await expect(anyway).toBeVisible()
  await expect(first).toBeHidden()
  await expect(anyway).toContainText("DNS records: panel.acme.cloud")
  await expect(anyway).toContainText("SSL rules or origin-pull certificates in zones: acme.cloud")
  await expect(anyway).toContainText("Origin CA certificates: panel.acme.cloud")
  await expect(anyway).toContainText("Zone settings Kubeify changed: Authenticated Origin Pulls in acme.cloud (was off)")
  // The dialog lists the structured `left_at_cloudflare`, not the refusal's detail text.
  await expect(anyway).not.toContainText("Wait a minute for Kubeify")
  await anyway.getByRole("textbox").fill(NAME)
  await anyway.getByRole("button", { name: "Disconnect anyway" }).click()
  await expect(anyway).toBeHidden()
  expect(deletes).toEqual([{ confirm: NAME }, { confirm: NAME, leave_at_cloudflare: true }])
})

test("a disconnect refused while customer domains use the connection links the resources", async ({ page }) => {
  const deletes: unknown[] = []
  await sampleCloudflare(page, deletes, "in_use")
  await page.goto("/settings/instance/cloudflare")
  await settledPage(page)
  await page.getByRole("button", { name: `Actions for ${NAME}`, exact: true }).click()
  await page.getByRole("menuitem", { name: "Disconnect" }).click()
  const dialog = page.getByRole("alertdialog", { name: `Disconnect ${NAME}?` })
  await dialog.getByRole("textbox").fill(NAME)
  await dialog.getByRole("button", { name: "Disconnect", exact: true }).click()

  // The dialog stays open with the resources, each linked to its Domains tab; no "anyway" step.
  const alert = dialog.getByRole("alert")
  await expect(alert).toContainText("Customer domains use this connection. Turn them off in these resources first:")
  for (const r of IN_USE) await expect(alert.getByRole("link", { name: r.name })).toHaveAttribute("href", new RegExp(`/resources/${r.id}/domains/?$`))
  await expect(alert).not.toContainText("Turn customer domains off there first")
  await expect(page.getByRole("alertdialog", { name: `Disconnect ${NAME} anyway?` })).toHaveCount(0)
  expect(deletes).toEqual([{ confirm: NAME }])
})

for (const viewport of [
  { width: 1440, height: 900 },
  { width: 390, height: 844 },
]) {
  test(`long Cloudflare states wrap without scrolling the page sideways at ${viewport.width}px`, async ({ page }) => {
    await page.setViewportSize(viewport)
    await sampleCloudflare(page, [])
    await page.goto("/settings/instance/cloudflare")
    await settledPage(page)
    await expect(page.getByText("kubeify-saas-fallback-8695fabb15.customer-domains-of-a-long-zone-name.acme.cloud")).toBeVisible()
    const width = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }))
    expect(width.scroll).toBeLessThanOrEqual(width.client)
    // The reason is shown in full, not cut off with an ellipsis.
    const reason = page.getByText(/the token cannot write Configuration Rules on acme\.cloud/).first()
    await expect(reason).toBeVisible()
    if (viewport.width > 900) {
      // The take-over button of a row is on screen.
      const button = page.getByRole("button", { name: "Take over records" })
      await button.scrollIntoViewIfNeeded()
      const box = await button.boundingBox()
      expect(box && box.x + box.width).toBeLessThanOrEqual(viewport.width)
    }
  })
}

test("taking over records confirms the request while DNS checks are pending", async ({ page }) => {
  await sampleCloudflare(page, [])
  await page.route("**/api/v1/instance/cloudflare/dns/take-over", (route) => route.fulfill({ json: {} }))
  await page.goto("/settings/instance/cloudflare")
  await settledPage(page)
  await page.getByRole("button", { name: "Take over records" }).click()
  await expect(page.getByText("Check the DNS status for progress or missing permissions.").first()).toBeVisible()
})
