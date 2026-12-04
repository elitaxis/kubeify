import type { Route } from "next"

export interface SubnavItem {
  href: Route
  label: string
  keywords?: string[]
  // Shown only when the person holds this org permission.
  permission?: string
}

export interface SubnavGroup {
  label: string
  items: SubnavItem[]
}

export const orgSettings: SubnavGroup = {
  label: "Organization",
  items: [
    { href: "/settings/org" as Route, label: "General", keywords: ["organization", "name", "slug", "delete"] },
    // Project- and environment-scoped roles are managed on each project's page.
    // Every member sees Members: without member:read it shows only their own roles, which is where they leave.
    { href: "/settings/members" as Route, label: "Members", keywords: ["invite", "people", "team", "users", "leave"] },
    { href: "/settings/roles" as Route, label: "Roles", keywords: ["permissions", "custom role", "rbac"], permission: "member:read" },
    { href: "/settings/integrations/github" as Route, label: "GitHub", keywords: ["github app", "connect github", "webhooks", "installations", "integrations", "pull requests"] },
    { href: "/settings/notifications" as Route, label: "Notifications", keywords: ["slack", "discord", "telegram", "email", "webhook", "alerts", "channels"], permission: "notification:manage" },
    { href: "/settings/runtime-policy" as Route, label: "Runtime policy", keywords: ["privileged", "host network", "docker socket", "root", "digest", "deploy controls"] },
    { href: "/settings/certificates" as Route, label: "Certificates", keywords: ["tls", "https", "ssl", "acme", "lets encrypt", "dns providers", "dns-01", "cloudflare", "route53", "wildcard", "upload certificate"] },
    { href: "/settings/registry" as Route, label: "Registry and Git", keywords: ["docker registry", "git host keys", "known hosts", "ssh"], permission: "provider:manage" },
    { href: "/settings/audit" as Route, label: "Audit log", keywords: ["history", "events", "export"], permission: "audit:read" },
    { href: "/settings/terminal-sessions" as Route, label: "Terminal sessions", keywords: ["shell", "recordings", "exec"], permission: "audit:read" },
  ],
}

export const instanceSettings: SubnavGroup = {
  label: "Instance",
  items: [
    { href: "/settings/instance" as Route, label: "Sign-in and registration", keywords: ["registration", "2fa", "two-factor", "passkeys"] },
    { href: "/settings/instance/providers" as Route, label: "Sign-in providers", keywords: ["oauth", "oidc", "sso", "github", "google"] },
    { href: "/settings/instance/orgs" as Route, label: "Organizations", keywords: ["orgs", "default organization", "tenants"] },
    { href: "/settings/instance/network" as Route, label: "Private network", keywords: ["mesh", "wireguard", "tailscale", "headscale", "overlay", "key rotation"] },
    { href: "/settings/instance/domains" as Route, label: "Domains", keywords: ["panel domain", "bootstrap port", "preview domains", "wildcard", "sslip", "traefik"] },
    { href: "/settings/instance/certificates" as Route, label: "Certificates", keywords: ["acme", "lets encrypt", "zerossl", "eab", "tls", "panel certificate", "dns providers"] },
    { href: "/settings/instance/registry" as Route, label: "Registry", keywords: ["images", "garbage collection", "gc"] },
    { href: "/settings/instance/operations" as Route, label: "Terminals and logs", keywords: ["host shell", "recording", "log retention"] },
    { href: "/settings/instance/mail" as Route, label: "Mail", keywords: ["smtp", "resend", "email"] },
    { href: "/settings/instance/keys" as Route, label: "Encryption keys", keywords: ["rotate", "secrets", "master key"] },
    { href: "/settings/instance/updates" as Route, label: "Updates", keywords: ["kubeify version", "upgrade", "self-update", "release", "channel", "beta", "rollback", "agents", "auto-update"] },
    { href: "/settings/instance/audit" as Route, label: "Instance audit log", keywords: ["history", "events"] },
  ],
}

export const personalSettings: SubnavGroup = {
  label: "This browser",
  items: [{ href: "/settings" as Route, label: "Preferences", keywords: ["appearance", "version", "about"] }],
}

export const accountNav: SubnavGroup = {
  label: "Account",
  items: [
    { href: "/account" as Route, label: "Profile", keywords: ["name", "email"] },
    { href: "/account/security" as Route, label: "Security", keywords: ["password", "two-factor", "totp", "passkeys", "recovery codes"] },
    { href: "/account/sessions" as Route, label: "Sessions", keywords: ["devices", "sign out everywhere"] },
    { href: "/account/tokens" as Route, label: "API tokens", keywords: ["token", "cli", "automation"] },
    { href: "/account/notifications" as Route, label: "Notifications", keywords: ["email", "alerts", "mute"] },
  ],
}
