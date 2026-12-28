import { createFileRoute } from "@tanstack/react-router"
import { ConsentPlaceholder, ConsentScreen } from "@/features/auth/consent-screen"
import { requireSession } from "@/lib/session"

export const Route = createFileRoute("/_auth/oauth/authorize")({
  staticData: { title: "Connect an app" },
  ssr: false,
  beforeLoad: requireSession({ returnAfterEnrolling: true }),
  pendingComponent: ConsentPlaceholder,
  pendingMs: 0,
  pendingMinMs: 0,
  component: ConsentScreen,
})
