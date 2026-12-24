# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- Developers and small teams who run their own servers and want to deploy and operate apps on them without a hosted PaaS.
- An instance admin who installs Kubeify, enrolls servers, and manages sign-in, mail, registration and updates.
- Org members with roles (Owner, Admin, Maintainer, Deployer, Viewer, custom) who deploy, approve, read logs and open terminals, sometimes from a phone during an incident.

## Product purpose

Kubeify is a self-hosted platform for deploying and operating apps on your own servers, on Docker or Kubernetes. Projects hold environments; environments hold apps, databases and cron jobs. Success is a person trusting it with production: they can always tell what is running, what changed, and what is about to change.

## Design direction

Swiss monochrome (option 01, chosen by the owner; see `../docs/design.md`), with the Railway-style structure of variation A: a labeled sidebar that collapses to a 56px rail, and a 48px top bar, each project a canvas of its resources with the open one in a panel beside it. Modern, clean and organized: ink on near-white with one solid primary per view, Geist and Geist Mono on one type scale, hairline rules and type weight for structure, color only in small status dots beside plain sentences, and a dense, aligned layout fit for an ops tool. Light and dark are both designed. Nothing decorative, no metaphors, no filler copy, sentence case throughout.

## Constraints

- A standalone Next.js frontend calling the Rust API at `/api/v1`; no business logic in Next.js. All interactive behavior from `@ui-sdk/react`.
- Top-level navigation is Overview (the landing page: the org at a glance and what needs attention), then Projects, Servers, Backups, Settings, in a labeled sidebar that collapses to a slim icon rail (a bottom tab bar on phones). Overview is the one deliberate addition to spec §12's four ([n66](../docs/decisions.md#n66)). Resources have Overview, Deployments, Domains, Troubleshoot (Logs and Terminal), Security (image vulnerability scans, [n71](../docs/decisions.md#n71)) and Settings (General and Variables). Shared storage has Overview and Settings. One Activity feed per project.
- WCAG 2.2 AA in both themes, keyboard navigable, visible focus, reduced motion respected.
- Most features have no API yet; the UI says so instead of faking them, and sample data is labeled.
- Clean room: nothing may reference or resemble Coolify.
