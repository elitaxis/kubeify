import { createFileRoute } from "@tanstack/react-router"
import { ChatScreen } from "@/features/chat/chat-screen"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/chat")({
  staticData: { title: "AI chat" },
  loader: (args) => load(args, "/account/ai"),
  component: ChatScreen,
})
