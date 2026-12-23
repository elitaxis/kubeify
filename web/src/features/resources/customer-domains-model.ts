// Pure helpers for customer domains (Cloudflare for SaaS, decision n79): Cloudflare's statuses as words and the
// text a customer gets. No React and no `@/` runtime imports, so the unit tests run this file directly.
import type { CustomHostname } from "@/lib/api/types"

// A Cloudflare status as words ("pending_validation" → "pending validation").
export function words(s: string | null | undefined): string {
  return (s ?? "").replaceAll("_", " ")
}

// The records to hand the customer: the CNAME, the optional ownership TXT, and whatever else is required (the
// certificate's TXT with TXT validation).
export function customerRecords(h: Pick<CustomHostname, "records">): CustomHostname["records"] {
  return h.records.filter((r) => r.purpose === "routing" || r.purpose === "ownership" || r.required)
}

// What to send a customer: plain text they can paste into a ticket or their DNS provider's form.
export function customerInstructions(h: Pick<CustomHostname, "hostname" | "records">): string {
  const lines = [`To use ${h.hostname} with our service, add these DNS records at your DNS provider:`, ""]
  for (const r of customerRecords(h)) {
    const note = r.required ? "" : " (optional: lets us validate the name before you switch the CNAME)"
    lines.push(`${r.type}  ${r.name}  →  ${r.value}${note}`)
  }
  lines.push("", "A name at the root of your domain (no subdomain) needs a DNS provider that supports CNAME flattening or ALIAS records.")
  return lines.join("\n")
}

// What to say under a customer domain's name besides Cloudflare's errors (review round 2): its SSL Full exception,
// an end-to-end check that did not reach the app, a removal that cannot succeed.
export function hostnameNotes(
  h: Pick<CustomHostname, "state" | "errors" | "last_error" | "ssl_exception" | "check" | "cleanup">,
): string[] {
  const notes: string[] = []
  if (h.errors.length) notes.push(h.errors.join(" "))
  else if (h.last_error) notes.push(h.last_error)
  if (h.ssl_exception === "on") notes.push("For this name only, Cloudflare doesn’t check the app’s certificate, because it refused it.")
  if (h.ssl_exception === "declined") notes.push("Cloudflare checks the app’s certificate for this name again.")
  if (h.state === "active" && h.check.result && h.check.result !== "reached" && h.check.detail) notes.push(`Not verified end to end: ${h.check.detail.trimEnd().replace(/([^.!?…])\.*$/, "$1.")}`)
  if (h.state === "deleting" && h.cleanup?.blocked) {
    notes.push(
      h.cleanup.blocked === "auth"
        ? "Kubeify cannot remove it: Cloudflare refuses the connection’s token. Update the token, or disconnect anyway to leave it at Cloudflare."
        : "Kubeify cannot remove it: the zone is no longer in the Cloudflare account. Delete the connection or organization anyway to stop tracking it.",
    )
  }
  return notes
}
