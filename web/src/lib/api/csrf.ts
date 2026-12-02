// The server's CSRF scheme lands with sessions in Phase 1. Until then this hook sends nothing.

export const CSRF_HEADER = "X-CSRF-Token"

type CsrfTokenProvider = () => string | null | undefined

let provider: CsrfTokenProvider = () => null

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
