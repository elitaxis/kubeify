import type { Metadata } from "next"
import { ProviderScreen } from "@/features/instance/providers-screen"

export const metadata: Metadata = { title: "Sign-in provider" }

export default async function Page({ params }: PageProps<"/settings/instance/providers/[providerId]">) {
  const { providerId } = await params
  return <ProviderScreen providerId={providerId} />
}
