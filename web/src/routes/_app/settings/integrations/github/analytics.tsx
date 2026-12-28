import { createFileRoute } from "@tanstack/react-router"
import { RunnerAnalyticsScreen } from "@/features/github/runner-analytics"

export const Route = createFileRoute("/_app/settings/integrations/github/analytics")({
  staticData: { title: "CI analytics" },
  component: RunnerAnalyticsScreen,
})
