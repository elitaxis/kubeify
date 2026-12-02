import type { Metadata } from "next"
import { TokensScreen } from "@/features/account/sessions-tokens"

export const metadata: Metadata = { title: "API tokens" }

export default function Page() {
  return <TokensScreen />
}
