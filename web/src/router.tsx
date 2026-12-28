import { createRouter } from "@tanstack/react-router"
import { setupRouterSsrQueryIntegration } from "@tanstack/react-router-ssr-query"
import { RouteError } from "@/components/shell/message-page"
import { getQueryClient } from "@/lib/data"
import { parseSearch, stringifySearch } from "@/lib/search"
import { routeTree } from "./routeTree.gen"

export function getRouter() {
  const queryClient = getQueryClient()
  const router = createRouter({
    routeTree,
    context: { queryClient },
    parseSearch,
    stringifySearch,
    // Pointing at a link loads its page's code. Loaders skip their requests then (`load` in lib/data.ts), and run
    // on every navigation: TanStack Query decides what is fetched.
    defaultPreload: "intent",
    defaultPreloadStaleTime: 0,
    defaultErrorComponent: RouteError,
    // An unknown address gets the standalone page, never one inside the signed-in shell.
    notFoundMode: "root",
    scrollRestoration: true,
  })
  setupRouterSsrQueryIntegration({ router, queryClient })
  return router
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof getRouter>
  }
  // Every page names itself; the root route turns it into the document title.
  interface StaticDataRouteOption {
    title?: string
  }
}
