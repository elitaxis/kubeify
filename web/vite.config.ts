import { fileURLToPath } from "node:url"
import { tanstackStart } from "@tanstack/react-start/plugin/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

const apiUrl = process.env.KUBEIFY_API_URL ?? "http://127.0.0.1:8080"
const at = (path: string) => fileURLToPath(new URL(path, import.meta.url))

// The gallery's route files (scripts/finish-build.mjs leaves out the same ones).
const GALLERY = "^(\\[_\\]gallery|_kit|_mock)"

export default defineConfig(({ command }) => {
  // The design gallery (/_gallery) exists only in development or with KUBEIFY_GALLERY=1. Release builds use a
  // route tree generated without its files, so none of its code is in them.
  const gallery = command === "serve" || process.env.KUBEIFY_GALLERY === "1"
  return {
    // `web/out` is what kubeify-server serves; scripts/finish-build.mjs renders the pages into it with the
    // server bundle (dist/server). Start's own prerenderer isn't used: it asks a preview server over HTTP, and a page whose
    // request fails is left out without failing the build (its retry skips pages it has seen).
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
      }),
      react(),
    ],
  }
})
