# Product

<!-- impeccable:product-schema 1 -->

> Written by a design sub-agent from the delegation brief and `docs/spec.md`, without a live interview (no answer channel in a delegated run). Every fact below comes from those two sources; items marked *(inferred)* are reasonable readings of them, not confirmed answers.

## Platform

web

## Users

- Developers and small teams who run their own servers and want to deploy and operate apps on them without a hosted PaaS.
- An instance admin (the first owner) who installs Kubeify, enrolls servers, and manages sign-in, mail, registration and updates.
- Org members with roles (Owner, Admin, Maintainer, Deployer, Viewer, custom) who deploy, approve, watch logs, and occasionally open a terminal.
- *(inferred)* Most sessions are at a desk during working hours; the critical ones are incident checks on a phone or laptop at odd hours, where a person must read status, logs and approvals fast and correctly.

## Product Purpose

Kubeify is a self-hosted platform for deploying and operating apps on your own servers, on Docker or Kubernetes. Projects hold environments; environments hold apps, databases and cron jobs; resources run on enrolled servers. It handles builds, deploys, rollbacks, domains and TLS, backups and restore, host maintenance and updates, web terminals, and approvals. Success is a person trusting it with production: they can always tell what is running, what changed, and what is about to change.

## Positioning

It runs on hardware the user owns, with guardrails a hosted platform does not need: signed releases, approvals before risky changes, destructive actions confirmed by typing the resource name, backups that test-restore, and one Activity feed per project recording deploys, approvals and config changes.

## Operating Context

- Install via `install.sh`; first visit is a bootstrap HTTPS port with an internal-CA certificate, then a first-run setup that creates the owner.
- Day to day: check project and environment health, deploy or roll back, read deploy and runtime logs, edit environment variables and domains, approve or reject pending changes, inspect servers and their updates.
- Mobile use is for monitoring, logs, approvals, and redeploy/rollback; everything else is desktop or tablet.

## Capabilities and Constraints

- Frontend is a standalone Next.js build calling the Rust API at `/api/v1` with the session cookie; no business logic in Next.js.
- All interactive behavior comes from UI SDK (`@ui-sdk/react`).
- Information architecture is fixed by the spec: top-level Projects, Servers, Backups, Settings only. Resource tabs: Overview, Deployments, Logs, Terminal, Environment, Domains, Settings. Server tabs: Overview, Workloads, Updates, Terminal, Settings. A single Activity feed per project.
- Light, dark and system themes; no flash of the wrong theme; WCAG AA in both.
- Clean room: nothing may reference or resemble Coolify.
- Most features do not have APIs yet; the UI must not fake them.

## Brand Commitments

- Name: Kubeify (always one word, capital K).
- One accent color, a single type scale, calm-but-visible status ("Running, 3 of 3 healthy"), empty states with a single primary action, a command palette on Cmd/Ctrl+K.
- The owner judged the Phase 0 look "way too generic". It must not read as a Vercel, Linear or shadcn clone.

## Evidence on Hand

No customers, testimonials, benchmarks or usage numbers exist. Every example resource, server, log line and metric in the UI is illustrative and must be labeled as sample data where it appears.

## Product Principles

1. Trust is earned by legibility: the current state and the last change are always one glance away.
2. Every action has exactly one obvious home.
3. Destructive and production-affecting actions are deliberate, never accidental.
4. Honest about what exists: unavailable features say so instead of pretending.

## Accessibility & Inclusion

WCAG 2.2 AA in both themes, keyboard navigable, visible focus, screen-reader labels on every control, `prefers-reduced-motion` respected.
