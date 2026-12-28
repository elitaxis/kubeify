import { createFileRoute } from "@tanstack/react-router"
import { ProfileScreen } from "@/features/account/profile-screen"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/account/")({
  staticData: { title: "Account" },
  loader: (args) => load(args, "/me"),
  component: ProfileScreen,
})
