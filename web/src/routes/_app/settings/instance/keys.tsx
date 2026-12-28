import { createFileRoute } from "@tanstack/react-router"
import { KeysScreen } from "@/features/instance/keys-screen"

export const Route = createFileRoute("/_app/settings/instance/keys")({
  staticData: { title: "Encryption keys" },
  component: KeysScreen,
})
