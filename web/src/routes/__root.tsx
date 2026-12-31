import geistMonoUrl from "@fontsource-variable/geist-mono/files/geist-mono-latin-wght-normal.woff2?url"
import geistUrl from "@fontsource-variable/geist/files/geist-latin-wght-normal.woff2?url"
import type { QueryClient } from "@tanstack/react-query"
import { createRootRouteWithContext, HeadContent, Outlet, Scripts } from "@tanstack/react-router"
import type { ReactNode } from "react"
import iconUrl from "@/assets/icon.svg?url"
import { NotFound } from "@/components/shell/message-page"
import { themeBootScript, themeColors } from "@/components/theme/color-scheme"
import { ThemePreferences } from "@/components/theme/theme-preferences"
import "@/styles/globals.css"

const font = (href: string) => ({ rel: "preload", href, as: "font", type: "font/woff2", crossOrigin: "anonymous" as const })

export const Route = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  head: ({ matches }) => {
    // Only this route matches an unknown address.
    const title = matches.length === 1 ? "Page not found" : matches.at(-1)?.staticData.title
    return {
      meta: [
        { charSet: "utf-8" },
        { name: "viewport", content: "width=device-width, initial-scale=1, viewport-fit=cover" },
        { title: title ? `${title} · Kubeify` : "Kubeify" },
        { name: "description", content: "Deploy and operate apps on your own servers." },
        { name: "application-name", content: "Kubeify" },
        { name: "robots", content: "noindex, nofollow" },
        { name: "color-scheme", content: "light dark" },
      ],
      links: [{ rel: "icon", type: "image/svg+xml", href: iconUrl }, font(geistUrl), font(geistMonoUrl)],
    }
  },
  shellComponent: RootDocument,
  component: Outlet,
  notFoundComponent: NotFound,
})

// Prerendered once as static HTML. kubeify-server adds a fresh Content-Security-Policy nonce to every <script> of
// a page as it serves it (crates/server/src/http/ui.rs), so the scripts here carry none.
function RootDocument({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <HeadContent />
        {/* Two of one name, and the script below changes them: not for HeadContent, which keeps one of each. */}
        <meta name="theme-color" media="(prefers-color-scheme: light)" content={themeColors.light} suppressHydrationWarning />
        <meta name="theme-color" media="(prefers-color-scheme: dark)" content={themeColors.dark} suppressHydrationWarning />
        <script dangerouslySetInnerHTML={{ __html: themeBootScript() }} />
      </head>
      <body>
        <ThemePreferences>{children}</ThemePreferences>
        <Scripts />
      </body>
    </html>
  )
}
