import { NextResponse, type NextRequest } from "next/server"

/**
 * Content-Security-Policy for every page (security review, Phase 10): a
 * fresh nonce per request, which Next.js puts on its own scripts and the
 * root layout on the theme boot script. No `unsafe-eval` and no inline
 * scripts without the nonce, so injected markup cannot run script even if a
 * rendering bug let it in. Styles keep `'unsafe-inline'` (React style
 * attributes; a nonce cannot cover those).
 *
 * `form-action` also allows https targets: registering a GitHub App posts
 * its manifest to GitHub (or a GitHub Enterprise Server).
 */
export function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64")
  const dev = process.env.NODE_ENV === "development"
  const https = request.headers.get("x-forwarded-proto") === "https" || request.nextUrl.protocol === "https:"
  const host = request.headers.get("host") ?? request.nextUrl.host
  // Job streams and terminals: same-origin WebSockets ('self' does not
  // match ws: in every browser).
  const sockets = /^[A-Za-z0-9.:[\]-]+$/.test(host) ? ` ${https ? "wss" : "ws"}://${host}` : ""
  const policy = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' blob: data:",
    "font-src 'self'",
    `connect-src 'self'${sockets}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self' https:",
    "frame-ancestors 'none'",
    ...(https ? ["upgrade-insecure-requests"] : []),
  ].join("; ")

  const requestHeaders = new Headers(request.headers)
  requestHeaders.set("x-nonce", nonce)
  requestHeaders.set("Content-Security-Policy", policy)
  const response = NextResponse.next({ request: { headers: requestHeaders } })
  response.headers.set("Content-Security-Policy", policy)
  return response
}

export const config = {
  matcher: [
    {
      // Pages only: not the API (served by the Rust server), static assets
      // or prefetches.
      source: "/((?!api|_next/static|_next/image|favicon.ico|icon|apple-icon).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
}
