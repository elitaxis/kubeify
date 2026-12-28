import { createFileRoute } from "@tanstack/react-router"
import { AppFrame, AppPlaceholder } from "@/components/shell/app-frame"
import { load } from "@/lib/data"
import { requireSession } from "@/lib/session"

// Everything behind sign-in. Only the browser knows the session, so the prerendered page is the placeholder, and
// the same file serves a route for every id in it.
export const Route = createFileRoute("/_app")({
  ssr: false,
  beforeLoad: requireSession(),
  loader: (args) => load(args, "/orgs", "/servers", "/version"),
  pendingComponent: AppPlaceholder,
  pendingMs: 0,
  pendingMinMs: 0,
  component: AppFrame,
})
