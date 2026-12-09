import type { Metadata, Viewport } from "next"
import localFont from "next/font/local"
import type { ReactNode } from "react"
import { themeBootScript, themeColors } from "@/components/theme/color-scheme"
import { ThemePreferences } from "@/components/theme/theme-preferences"
import "./globals.css"

const geist = localFont({
  src: "../../node_modules/@fontsource-variable/geist/files/geist-latin-wght-normal.woff2",
  weight: "100 900",
  style: "normal",
  display: "swap",
  variable: "--font-geist",
  fallback: ["ui-sans-serif", "system-ui", "sans-serif"],
})

const geistMono = localFont({
  src: "../../node_modules/@fontsource-variable/geist-mono/files/geist-mono-latin-wght-normal.woff2",
  weight: "100 900",
  style: "normal",
  display: "swap",
  variable: "--font-geist-mono",
  fallback: ["ui-monospace", "monospace"],
})

export const metadata: Metadata = {
  title: { default: "Kubeify", template: "%s · Kubeify" },
  description: "Deploy and operate apps on your own servers.",
  applicationName: "Kubeify",
  robots: { index: false, follow: false },
}

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover",
}

// Built once as static HTML (`output: "export"`). kubeify-server adds a fresh Content-Security-Policy nonce to
// every <script> of a page as it serves it (crates/server/src/http/ui.rs), so the scripts here carry none.
export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${geist.variable} ${geistMono.variable}`} suppressHydrationWarning>
      <head>
        <meta name="color-scheme" content="light dark" />
        <meta name="theme-color" media="(prefers-color-scheme: light)" content={themeColors.light} />
        <meta name="theme-color" media="(prefers-color-scheme: dark)" content={themeColors.dark} />
        <script dangerouslySetInnerHTML={{ __html: themeBootScript() }} />
      </head>
      <body>
        <ThemePreferences>{children}</ThemePreferences>
      </body>
    </html>
  )
}
