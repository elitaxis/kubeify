import type { Metadata } from "next"
import { GithubAppScreen } from "@/features/github/github-settings"

export const metadata: Metadata = { title: "GitHub app" }

export default async function Page({ params }: PageProps<"/settings/integrations/github/[appId]">) {
  const { appId } = await params
  return <GithubAppScreen appId={appId} />
}
