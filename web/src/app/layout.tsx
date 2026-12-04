import type { Metadata, Viewport } from "next"
import localFont from "next/font/local"
import { headers } from "next/headers"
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

export default async function RootLayout({ children }: { children: ReactNode }) {
  // The Content-Security-Policy nonce from src/proxy.ts (pages render per
  // request so every response gets a fresh one).
  const nonce = (await headers()).get("x-nonce") ?? undefined
  return (
    <html lang="en" className={`${geist.variable} ${geistMono.variable}`} suppressHydrationWarning>
      <head>
        <meta name="color-scheme" content="light dark" />
        <meta name="theme-color" media="(prefers-color-scheme: light)" content={themeColors.light} />
        <meta name="theme-color" media="(prefers-color-scheme: dark)" content={themeColors.dark} />
        <script nonce={nonce} dangerouslySetInnerHTML={{ __html: themeBootScript() }} />
      </head>
      <body>
        <ThemePreferences nonce={nonce}>{children}</ThemePreferences>
      </body>
    </html>
  )
}
