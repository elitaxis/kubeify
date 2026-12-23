import { ApiError, NetworkError } from "./problem"

// Plain-language text for the server's `reason` codes (docs/api.md, "Reason codes").
const reasonMessages: Record<string, string> = {
  invalid_credentials: "The email or password is incorrect.",
  invalid_code: "That code didn’t work. Check your authenticator’s clock and try again.",
  challenge_invalid: "This sign-in attempt expired. Start again.",
  invalid_passkey: "That passkey isn’t registered here.",
  invalid_token: "This API token is invalid, expired or revoked.",
  invalid_setup_token: "The setup token is incorrect.",
  csrf: "Your session changed in another tab. Reload the page and try again.",
  cross_origin: "This request came from another site and was refused.",
  session_required: "This needs a signed-in browser session. An API token can’t do it.",
  two_factor_setup_required: "Set up two-factor authentication to keep using Kubeify.",
  two_factor_required: "This Kubeify requires two-factor authentication. Add another method before removing this one.",
  reauthentication_required: "Confirm it’s you to continue.",
  reauthentication_failed: "That password, code or passkey wasn’t accepted.",
  session_revoked: "This session was signed out. Sign in again.",
  last_sign_in_method: "This is your last way to sign in. Add another before removing it.",
  email_not_verified: "Verify your email address before signing in.",
  token_invalid: "This link has expired or was already used.",
  registration_closed: "Sign-up is closed here. Ask a Kubeify admin for an invite.",
  mail_not_configured: "Kubeify can’t send email yet, so this isn’t available. Ask a Kubeify admin to set up email.",
  password_sign_in_disabled: "Password sign-in is turned off here. Use a passkey or another provider.",
  passkeys_disabled: "Passkeys are turned off in this Kubeify.",
  passkeys_unavailable: "Passkeys need a domain name. Sign in another way, then ask a Kubeify admin to set the web address.",
  setup_completed: "Setup is already done. Sign in instead.",
  setup_token_missing: "The setup token is missing. Run kubeify install --new-setup-token on the main Kubeify server.",
  would_lock_out: "That would lock you out: you have no other way to sign in.",
  totp_already_enabled: "An authenticator app is already set up.",
  passkey_exists: "This passkey is already registered.",
  identity_in_use: "That account is already linked to another Kubeify user.",
  identity_belongs_to_other_account:
    "That account’s email address belongs to another Kubeify user, so it wasn’t linked. Sign in as that user to link it.",
  oauth_denied: "The sign-in provider refused or cancelled the sign-in.",
  oauth_invalid_state: "That sign-in link expired. Try again.",
  oauth_failed: "The provider didn’t complete the sign-in. Try again.",
  provider_unavailable: "That sign-in provider isn’t available right now.",
  email_missing: "The provider didn’t share an email address.",
  // Also sent when the provider's emails are only assumed verified, so it never claims why.
  account_exists:
    "An account with this email already exists. Sign in to it another way, then link this provider under Account → Security.",
  default_org:
    "This is the default organization. Choose another default organization before deleting it.",
  only_org: "This is the only organization. Kubeify needs at least one.",
  account_disabled: "This account is disabled.",
}

export function reasonMessage(reason: string | null | undefined): string | undefined {
  return reason ? reasonMessages[reason] : undefined
}

export function retryText(seconds: number | undefined): string {
  if (!seconds || seconds <= 0) return "Try again later."
  if (seconds < 60) return `Try again in ${Math.ceil(seconds)} seconds.`
  const minutes = Math.ceil(seconds / 60)
  return `Try again in ${minutes} ${minutes === 1 ? "minute" : "minutes"}.`
}

// One sentence for any failed request: the reason first, then the code, then the server's detail.
export function errorMessage(error: unknown, fallback = "Something went wrong. Try again."): string {
  if (error instanceof NetworkError) return error.message
  if (!(error instanceof ApiError)) return fallback
  if (error.reason === "locked") return `Too many failed attempts. ${retryText(error.retryAfter)}`
  const byReason = reasonMessage(error.reason)
  if (byReason) return byReason
  switch (error.code) {
    case "rate_limited":
      return `Too many requests. ${retryText(error.retryAfter)}`
    case "permission_denied":
      return "You don’t have permission to do that."
    case "not_found":
      return "This no longer exists, or you don’t have access to it."
    case "unavailable":
      return error.problem.detail ? sentence(error.problem.detail) : "Kubeify can’t do this right now."
    case "invalid_input":
      return error.fieldErrors[0] ? sentence(error.fieldErrors[0].message) : "Check the highlighted fields."
    case "internal":
      return "Kubeify ran into a problem. Try again."
    default:
      return error.problem.detail ? sentence(error.problem.detail) : fallback
  }
}

function sentence(text: string): string {
  const trimmed = text.trim()
  if (!trimmed) return trimmed
  const capital = trimmed.charAt(0).toUpperCase() + trimmed.slice(1)
  return /[.!?]$/.test(capital) ? capital : `${capital}.`
}

// Field errors keyed by field name, with the first letter capitalized. An error of one item of a list
// (`environments/1`) counts for the list's field too.
export function fieldErrors(error: unknown): Record<string, string> {
  if (!(error instanceof ApiError)) return {}
  const result: Record<string, string> = {}
  for (const item of error.fieldErrors) {
    const path = item.field.split("/")
    const key = path.pop() ?? item.field
    result[key] ??= sentence(item.message)
    const list = path.at(-1)
    if (/^\d+$/.test(key) && list) result[list] ??= sentence(item.message)
  }
  return result
}

export function isReason(error: unknown, ...reasons: string[]): boolean {
  return error instanceof ApiError && error.reason !== undefined && reasons.includes(error.reason)
}
