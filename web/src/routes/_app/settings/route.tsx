import { createFileRoute, Outlet } from "@tanstack/react-router"
import { SettingsShell } from "@/features/settings/settings-body"

export const Route = createFileRoute("/_app/settings")({
  component: () => (
    <SettingsShell>
      <Outlet />
    </SettingsShell>
  ),
})
