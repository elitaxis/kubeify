import type { Route } from "next"

export const DEFAULT_ROUTE = "/overview" as Route

// Pages a sign-in must not return to (they would loop or restart setup).
const AUTH_PAGES = ["/login", "/setup", "/signup"]

/**
 * The same-origin path a sign-in returns to, normalised; anything else is the default route.
 *
 * Refused: values not starting with "/", any control character or backslash (browsers drop tab and
 * newline from URLs and read "\" as "/", so "/\t/evil.example" or "/\evil.example" would become
 * "//evil.example"), anything that does not resolve to this origin, and a resolved path that still
 * starts with "//". Kept pure (no imports at run time) so `pnpm test:unit` can run it in Node.
 */
export function safeReturnTo(value: string | null | undefined, origin: string = currentOrigin()): Route {
  if (!value || !value.startsWith("/")) return DEFAULT_ROUTE
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code < 0x20 || code === 0x7f || code === 0x5c) return DEFAULT_ROUTE
  }
  let url: URL
  let base: URL
  try {
    base = new URL(origin)
    url = new URL(value, base)
  } catch {
    return DEFAULT_ROUTE
  }
  if (url.origin !== base.origin) return DEFAULT_ROUTE
  const path = `${url.pathname}${url.search}${url.hash}`
  if (path.startsWith("//")) return DEFAULT_ROUTE
  // Prefix match, as before: "/login", "/login/x" and "/loginx" are all refused.
  if (AUTH_PAGES.some((page) => url.pathname.startsWith(page))) return DEFAULT_ROUTE
  return path as Route
}

function currentOrigin(): string {
  return typeof location === "undefined" ? "http://localhost" : location.origin
}
