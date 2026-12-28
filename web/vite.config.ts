import { readdirSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { tanstackStart } from "@tanstack/react-start/plugin/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

const apiUrl = process.env.KUBEIFY_API_URL ?? "http://127.0.0.1:8080"
const at = (path: string) => fileURLToPath(new URL(path, import.meta.url))

// The id a route with ids is prerendered for: kubeify-server serves that page for every real id
// (`PLACEHOLDER` in crates/server/src/http/ui.rs).
const PLACEHOLDER = "_"
const GALLERY = "^(\\[_\\]gallery|_kit|_mock)"

// Every page, from its route file: _app/resources/$resourceId/logs.tsx is built as /resources/_/logs. Start would
// discover the ones without ids itself, but writes their index routes as folders (/login/index.html), which
// kubeify-server would only find after the placeholder page beside them.
function pages(gallery: boolean): { path: string }[] {
  const layouts = /(^|\/)(route|__root|_app|_auth|_kit|_mock)\.tsx$/
  return readdirSync(at("src/routes"), { recursive: true, encoding: "utf8" })
    .map((file) => file.replaceAll("\\", "/"))
    .filter((file) => file.endsWith(".tsx") && file !== "index.tsx" && !layouts.test(file) && (gallery || !new RegExp(GALLERY).test(file)))
    .map((file) => {
      const segments = file.replace(/\.tsx$/, "").split("/").filter((segment) => !segment.startsWith("_") && segment !== "index")
      return { path: `/${segments.map((segment) => (segment.startsWith("$") ? PLACEHOLDER : segment.replace("[_]", "_"))).join("/")}` }
    })
}

export default defineConfig(({ command }) => {
  // The design gallery (/_gallery) exists only in development or with KUBEIFY_GALLERY=1. Release builds use a
  // route tree generated without its files, so none of its code is in them.
  const gallery = command === "serve" || process.env.KUBEIFY_GALLERY === "1"
  return {
    // `web/out` is what kubeify-server serves; the server bundle (dist/server) only prerenders the pages.
    environments: { client: { build: { outDir: "out" } } },
    // Never inline assets: the Content-Security-Policy has no `data:` for fonts or scripts.
    build: { assetsInlineLimit: 0 },
    resolve: {
      tsconfigPaths: true,
      alias: gallery ? [] : [{ find: "./routeTree.gen", replacement: at("src/routeTree.release.gen.ts") }],
    },
    server: {
      port: 3000,
      // In production kubeify-server serves the API and the pages on one origin; in development Vite proxies it.
      proxy: { "/api": { target: apiUrl, changeOrigin: true, ws: true } },
    },
    plugins: [
      tanstackStart({
        router: gallery ? {} : { routeFileIgnorePattern: GALLERY, generatedRouteTree: "routeTree.release.gen.ts" },
        // One static page per route, as files (/projects → projects.html). kubeify-server redirects `/` itself, and
        // scripts/finish-build.mjs adds 404.html.
        prerender: { enabled: true, autoStaticPathsDiscovery: false, autoSubfolderIndex: false, crawlLinks: false, failOnError: true, retryCount: 3 },
        pages: pages(gallery),
      }),
      react(),
    ],
  }
})
