import { createFileRoute } from "@tanstack/react-router"
import { TerminalSessionsScreen } from "@/features/operations/settings-screens"

export const Route = createFileRoute("/_app/settings/terminal-sessions")({
  staticData: { title: "Terminal sessions" },
  component: TerminalSessionsScreen,
})
