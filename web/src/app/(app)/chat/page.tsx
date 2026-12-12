import type { Metadata } from "next"
import { ChatScreen } from "@/features/chat/chat-screen"

export const metadata: Metadata = { title: "AI chat" }

export default function ChatPage() {
  return <ChatScreen />
}
