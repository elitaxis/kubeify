import { createFileRoute, redirect } from "@tanstack/react-router"
import { HOME_ROUTE } from "@/components/shell/nav-items"

// kubeify-server redirects `/` itself; this covers development and links inside the app.
export const Route = createFileRoute("/")({
  beforeLoad: () => {
    throw redirect({ to: HOME_ROUTE, replace: true })
  },
})
