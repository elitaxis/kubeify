import type { StaticPath } from "@/lib/links"

export interface SubnavItem {
  to: StaticPath
  label: string
  keywords?: string[]
  // Shown only when the person holds this org permission.
  permission?: string
  // Other pages that count as being on this item ("/settings/roles/new" is under Members).
  also?: readonly StaticPath[]
  // Pages shown as tabs inside this item, the item's own page first. The item's `to` is its first tab.
  tabs?: readonly SubnavItem[]
}

export interface SubnavGroup {
  // Unlabeled groups show no heading (the organization's list on the Settings index).
  label?: string
  items: SubnavItem[]
  // The page that lists this group on phones, where the side list is hidden everywhere else.
  phoneIndex?: StaticPath
}

// The Settings overview lists the organization's pages and their tabs.
export const orgSettings: SubnavGroup = {
  label: "Organization",
  items: [
    // The overview names the org; its own page (rename, delete) opens from there.
    { to: "/settings", label: "Overview", keywords: ["organization", "summary"], also: ["/settings/org"] },
    {
      to: "/settings/members",
      label: "Members",
      keywords: ["invite", "people", "team", "users", "leave"],
      // Every member sees Members: without member:read it shows only their own roles, which is where they leave.
      tabs: [
        { to: "/settings/members", label: "Members", keywords: ["invite", "people", "team", "users", "leave"] },
        { to: "/settings/roles", label: "Roles", keywords: ["permissions", "custom role", "rbac"], permission: "member:read" },
      ],
    },
    {
      to: "/settings/integrations/github",
      label: "GitHub",
      keywords: ["github app", "connect github", "webhooks", "installations", "integrations", "pull requests", "vulnerability remediation", "automatic issues"],
      tabs: [
        { to: "/settings/integrations/github", label: "GitHub Apps", keywords: ["github app", "connect github", "webhooks", "installations", "integrations", "pull requests", "vulnerability remediation", "automatic issues"] },
        { to: "/settings/integrations/github/analytics", label: "CI analytics", keywords: ["actions", "github runners", "workflows", "jobs", "queue"], permission: "org:read" },
      ],
    },
    { to: "/settings/notifications", label: "Notifications", keywords: ["slack", "discord", "telegram", "email", "webhook", "alerts", "channels"], permission: "notification:manage" },
    {
      to: "/settings/runtime-policy",
      label: "Security",
      keywords: ["security"],
      tabs: [
        { to: "/settings/runtime-policy", label: "Safety rules", keywords: ["runtime policy", "privileged", "host network", "docker socket", "root", "digest", "deploy controls"] },
        { to: "/settings/audit", label: "Audit log", keywords: ["history", "events", "export"], permission: "audit:read" },
        { to: "/settings/terminal-sessions", label: "Terminal sessions", keywords: ["shell", "recordings", "exec"], permission: "audit:read" },
      ],
    },
    {
      to: "/settings/certificates",
      label: "Domains and certificates",
      keywords: ["tls", "https", "ssl", "acme", "lets encrypt", "dns providers", "dns-01", "cloudflare", "route53", "wildcard", "upload certificate", "generated domains", "wildcard base"],
    },
    {
      to: "/settings/cloudflare",
      label: "Cloudflare",
      keywords: ["cloudflare", "api token", "dns", "proxy", "origin certificate", "zones", "connect cloudflare"],
      permission: "provider:manage",
    },
    { to: "/settings/registry", label: "Image registry and Git", keywords: ["docker registry", "git host keys", "known hosts", "ssh"], permission: "provider:manage" },
  ],
}

// Where Kubeify's own settings start: the Settings overview's "Kubeify" row, and on phones their list.
export const instanceHome = "/settings/instance/overview" satisfies StaticPath

// Kubeify-wide settings (Kubeify admins): a group of their own below the organization's, in the same list, ordered by
// how often people need them.
export const instanceSettings: SubnavGroup = {
  label: "Kubeify",
  phoneIndex: instanceHome,
  items: [
    { to: instanceHome, label: "Overview", keywords: ["version", "about", "commit", "build"] },
    { to: "/settings/instance", label: "Sign-in and sign-up", keywords: ["registration", "sign up", "2fa", "two-factor", "passkeys"] },
    { to: "/settings/instance/providers", label: "Sign-in providers", keywords: ["oauth", "oidc", "sso", "github", "google"] },
    { to: "/settings/instance/orgs", label: "Organizations", keywords: ["orgs", "default organization", "tenants"] },
    { to: "/settings/instance/mail", label: "Email", keywords: ["mail", "smtp", "resend"] },
    { to: "/settings/instance/domains", label: "Addresses", keywords: ["panel domain", "domains", "bootstrap port", "preview domains", "generated domains", "wildcard", "sslip", "traefik", "behind cloudflare", "origin protection", "cloudflare-only firewall", "hide server address"] },
    { to: "/settings/instance/certificates", label: "Certificates", keywords: ["acme", "lets encrypt", "zerossl", "eab", "tls", "https", "panel certificate", "dns providers"] },
    { to: "/settings/instance/cloudflare", label: "Cloudflare", keywords: ["cloudflare", "api token", "panel domain", "zones", "ip ranges"] },
    { to: "/settings/instance/registry", label: "Image registry", keywords: ["registry", "images", "garbage collection", "gc", "clean up"] },
    { to: "/settings/instance/network", label: "Private network", keywords: ["mesh", "wireguard", "tailscale", "headscale", "overlay", "key rotation"] },
    { to: "/settings/instance/operations", label: "Terminals and logs", keywords: ["host shell", "server terminal", "recording", "log retention"] },
    { to: "/settings/instance/keys", label: "Encryption keys", keywords: ["rotate", "secrets", "master key"] },
    {
      to: "/settings/instance/updates",
      label: "Updates",
      keywords: ["kubeify version", "upgrade", "self-update", "release", "channel", "beta", "rollback", "agents", "auto-update"],
      tabs: [
        { to: "/settings/instance/updates", label: "Kubeify", keywords: ["kubeify version", "upgrade", "self-update", "release", "channel", "beta", "rollback", "agents", "auto-update"] },
        {
          to: "/settings/instance/security-updates",
          label: "Security updates",
          keywords: ["patches", "unattended upgrades", "security patches", "cve", "vulnerabilities", "image scanning", "trivy", "maintenance policy"],
        },
      ],
    },
    { to: "/settings/instance/audit", label: "Audit log", keywords: ["history", "events", "kubeify audit log"] },
  ],
}

export const accountNav: SubnavGroup = {
  label: "Account",
  phoneIndex: "/account",
  items: [
    { to: "/account", label: "Profile", keywords: ["name", "email"] },
    { to: "/account/preferences", label: "Preferences", keywords: ["appearance", "theme", "dark mode", "light mode", "keyboard shortcuts", "single-key shortcuts"] },
    { to: "/account/security", label: "Security", keywords: ["password", "two-factor", "totp", "passkeys", "recovery codes"] },
    { to: "/account/sessions", label: "Sessions", keywords: ["devices", "sign out everywhere"] },
    { to: "/account/tokens", label: "API tokens", keywords: ["token", "cli", "automation", "mcp", "oauth", "connected apps", "ai assistant", "claude"] },
    { to: "/account/notifications", label: "Notifications", keywords: ["email", "alerts", "mute"] },
  ],
}

function matches(pathname: string, to: string): boolean {
  if (to === "/settings" || to === "/account") return pathname === to
  return pathname === to || pathname.startsWith(`${to}/`)
}

// The item (or tab) a path belongs to: the longest matching `to` or `also` path wins, so
// /settings/instance/mail is Email, not Sign-in and sign-up.
export function currentItem<T extends SubnavItem>(items: readonly T[], pathname: string): T | undefined {
  let best: { item: T; length: number } | undefined
  for (const item of items) {
    for (const path of [item.to, ...(item.also ?? []), ...(item.tabs ?? []).flatMap((tab) => [tab.to, ...(tab.also ?? [])])]) {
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
