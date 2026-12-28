import { createFileRoute, Outlet } from "@tanstack/react-router"
import { AccountShell } from "@/features/settings/settings-body"

export const Route = createFileRoute("/_app/account")({
  component: () => (
    <AccountShell>
      <Outlet />
    </AccountShell>
  ),
})
