import { createFileRoute } from "@tanstack/react-router"
import { ServersScreen } from "@/features/servers/servers-screen"
import { load } from "@/lib/data"
import { searchParams } from "@/lib/search"

export const Route = createFileRoute("/_app/servers/")({
  staticData: { title: "Servers" },
  validateSearch: searchParams("add"),
  loader: (args) => load(args, "/clusters"),
  component: ServersScreen,
})
