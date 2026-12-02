// The server sets a readable CSRF cookie with every session; unsafe requests echo it in a header.
// `__Host-` is dropped only on plain-HTTP development servers (`auth.insecure_cookies`).

export const CSRF_HEADER = "X-CSRF-Token"
const CSRF_COOKIES = ["__Host-kubeify_csrf", "kubeify_csrf"] as const

type CsrfTokenProvider = () => string | null | undefined

// Responses that rotate the session also return the new token; it covers the moment
// before the browser has stored the new cookie.
let remembered: string | null = null

export function rememberCsrfToken(token: string | null | undefined): void {
  if (token) remembered = token
}

function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null
  for (const part of document.cookie.split(";")) {
    const index = part.indexOf("=")
    if (index > 0 && part.slice(0, index).trim() === name) return decodeURIComponent(part.slice(index + 1).trim())
  }
  return null
}

function cookieToken(): string | null {
  for (const name of CSRF_COOKIES) {
    const value = readCookie(name)
    if (value) return value
  }
  return null
}

let provider: CsrfTokenProvider = () => cookieToken() ?? remembered

export function setCsrfTokenProvider(next: CsrfTokenProvider): void {
  provider = next
}

export function csrfToken(): string | null {
  return provider() ?? null
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS", "TRACE"])

export function needsCsrf(method: string): boolean {
  return !SAFE_METHODS.has(method.toUpperCase())
}
