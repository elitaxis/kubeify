import type { Route } from "next"

export interface SubnavItem {
  href: Route
  label: string
  keywords?: string[]
  // Shown only when the person holds this org permission.
  permission?: string
  // Other pages that count as being on this item ("/settings/roles/new" is under Members).
  also?: readonly Route[]
  // Pages shown as tabs inside this item, the item's own page first. The item's `href` is its first tab.
  tabs?: readonly SubnavItem[]
}

export interface SubnavGroup {
  // Unlabeled groups show no heading (the organization's list on the Settings index).
  label?: string
  items: SubnavItem[]
  // The page that lists this group on phones, where the side list is hidden everywhere else.
  phoneIndex?: Route
}

const r = (path: string) => path as Route

// The Settings overview lists the organization's pages and their tabs.
export const orgSettings: SubnavGroup = {
  label: "Organization",
  items: [
    // The overview names the org; its own page (rename, delete) opens from there.
    { href: r("/settings"), label: "Overview", keywords: ["organization", "summary"], also: [r("/settings/org")] },
    {
      href: r("/settings/members"),
      label: "Members",
      keywords: ["invite", "people", "team", "users", "leave"],
      // Every member sees Members: without member:read it shows only their own roles, which is where they leave.
      tabs: [
        { href: r("/settings/members"), label: "Members", keywords: ["invite", "people", "team", "users", "leave"] },
        { href: r("/settings/roles"), label: "Roles", keywords: ["permissions", "custom role", "rbac"], permission: "member:read" },
      ],
    },
    {
      href: r("/settings/integrations/github"),
      label: "GitHub",
      keywords: ["github app", "connect github", "webhooks", "installations", "integrations", "pull requests", "vulnerability remediation", "automatic issues"],
      tabs: [
        { href: r("/settings/integrations/github"), label: "GitHub Apps", keywords: ["github app", "connect github", "webhooks", "installations", "integrations", "pull requests", "vulnerability remediation", "automatic issues"] },
        { href: r("/settings/integrations/github/analytics"), label: "CI analytics", keywords: ["actions", "github runners", "workflows", "jobs", "queue"], permission: "org:read" },
      ],
    },
    { href: r("/settings/notifications"), label: "Notifications", keywords: ["slack", "discord", "telegram", "email", "webhook", "alerts", "channels"], permission: "notification:manage" },
    {
      href: r("/settings/runtime-policy"),
      label: "Security",
      keywords: ["security"],
      tabs: [
        { href: r("/settings/runtime-policy"), label: "Safety rules", keywords: ["runtime policy", "privileged", "host network", "docker socket", "root", "digest", "deploy controls"] },
        { href: r("/settings/audit"), label: "Audit log", keywords: ["history", "events", "export"], permission: "audit:read" },
        { href: r("/settings/terminal-sessions"), label: "Terminal sessions", keywords: ["shell", "recordings", "exec"], permission: "audit:read" },
      ],
    },
    {
      href: r("/settings/certificates"),
      label: "Domains and certificates",
      keywords: ["tls", "https", "ssl", "acme", "lets encrypt", "dns providers", "dns-01", "cloudflare", "route53", "wildcard", "upload certificate", "generated domains", "wildcard base"],
    },
    {
      href: r("/settings/cloudflare"),
      label: "Cloudflare",
      keywords: ["cloudflare", "api token", "dns", "proxy", "origin certificate", "zones", "connect cloudflare"],
      permission: "provider:manage",
    },
    { href: r("/settings/registry"), label: "Image registry and Git", keywords: ["docker registry", "git host keys", "known hosts", "ssh"], permission: "provider:manage" },
  ],
}

// Where Kubeify's own settings start: the Settings overview's "Kubeify" row, and on phones their list.
export const instanceHome = r("/settings/instance/overview")

// Kubeify-wide settings (Kubeify admins): a group of their own below the organization's, in the same list, ordered by
// how often people need them.
export const instanceSettings: SubnavGroup = {
  label: "Kubeify",
  phoneIndex: instanceHome,
  items: [
    { href: instanceHome, label: "Overview", keywords: ["version", "about", "commit", "build"] },
    { href: r("/settings/instance"), label: "Sign-in and sign-up", keywords: ["registration", "sign up", "2fa", "two-factor", "passkeys"] },
    { href: r("/settings/instance/providers"), label: "Sign-in providers", keywords: ["oauth", "oidc", "sso", "github", "google"] },
    { href: r("/settings/instance/orgs"), label: "Organizations", keywords: ["orgs", "default organization", "tenants"] },
    { href: r("/settings/instance/mail"), label: "Email", keywords: ["mail", "smtp", "resend"] },
    { href: r("/settings/instance/domains"), label: "Addresses", keywords: ["panel domain", "domains", "bootstrap port", "preview domains", "generated domains", "wildcard", "sslip", "traefik", "behind cloudflare", "origin protection", "cloudflare-only firewall", "hide server address"] },
    { href: r("/settings/instance/certificates"), label: "Certificates", keywords: ["acme", "lets encrypt", "zerossl", "eab", "tls", "https", "panel certificate", "dns providers"] },
    { href: r("/settings/instance/cloudflare"), label: "Cloudflare", keywords: ["cloudflare", "api token", "panel domain", "zones", "ip ranges"] },
    { href: r("/settings/instance/registry"), label: "Image registry", keywords: ["registry", "images", "garbage collection", "gc", "clean up"] },
    { href: r("/settings/instance/network"), label: "Private network", keywords: ["mesh", "wireguard", "tailscale", "headscale", "overlay", "key rotation"] },
    { href: r("/settings/instance/operations"), label: "Terminals and logs", keywords: ["host shell", "server terminal", "recording", "log retention"] },
    { href: r("/settings/instance/keys"), label: "Encryption keys", keywords: ["rotate", "secrets", "master key"] },
    {
      href: r("/settings/instance/updates"),
      label: "Updates",
      keywords: ["kubeify version", "upgrade", "self-update", "release", "channel", "beta", "rollback", "agents", "auto-update"],
      tabs: [
        { href: r("/settings/instance/updates"), label: "Kubeify", keywords: ["kubeify version", "upgrade", "self-update", "release", "channel", "beta", "rollback", "agents", "auto-update"] },
        {
          href: r("/settings/instance/security-updates"),
          label: "Security updates",
          keywords: ["patches", "unattended upgrades", "security patches", "cve", "vulnerabilities", "image scanning", "trivy", "maintenance policy"],
        },
      ],
    },
    { href: r("/settings/instance/audit"), label: "Audit log", keywords: ["history", "events", "kubeify audit log"] },
  ],
}

export const accountNav: SubnavGroup = {
  label: "Account",
  phoneIndex: r("/account"),
  items: [
    { href: r("/account"), label: "Profile", keywords: ["name", "email"] },
    { href: r("/account/preferences"), label: "Preferences", keywords: ["appearance", "theme", "dark mode", "light mode", "keyboard shortcuts", "single-key shortcuts"] },
    { href: r("/account/security"), label: "Security", keywords: ["password", "two-factor", "totp", "passkeys", "recovery codes"] },
    { href: r("/account/sessions"), label: "Sessions", keywords: ["devices", "sign out everywhere"] },
    { href: r("/account/tokens"), label: "API tokens", keywords: ["token", "cli", "automation", "mcp", "oauth", "connected apps", "ai assistant", "claude"] },
    { href: r("/account/notifications"), label: "Notifications", keywords: ["email", "alerts", "mute"] },
  ],
}

function matches(pathname: string, href: string): boolean {
  if (href === "/settings" || href === "/account") return pathname === href
  return pathname === href || pathname.startsWith(`${href}/`)
}

// The item (or tab) a path belongs to: the longest matching href or `also` path wins, so
// /settings/instance/mail is Email, not Sign-in and sign-up.
export function currentItem<T extends SubnavItem>(items: readonly T[], pathname: string): T | undefined {
  let best: { item: T; length: number } | undefined
  for (const item of items) {
    for (const path of [item.href, ...(item.also ?? []), ...(item.tabs ?? []).flatMap((tab) => [tab.href, ...(tab.also ?? [])])]) {
      if (matches(pathname, path) && (!best || path.length > best.length)) best = { item, length: path.length }
    }
  }
  return best?.item
}

// Drops what the person can't open: items and tabs that need a permission they don't hold.
export function visibleItems(items: readonly SubnavItem[], can: (permission: string) => boolean): SubnavItem[] {
  return items.flatMap((item) => {
    if (item.permission && !can(item.permission)) return []
    if (!item.tabs) return [item]
    const tabs = item.tabs.filter((tab) => !tab.permission || can(tab.permission))
    return tabs.length > 0 ? [{ ...item, tabs }] : []
  })
}
