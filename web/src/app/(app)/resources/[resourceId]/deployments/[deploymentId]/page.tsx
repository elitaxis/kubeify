import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Deploy" }
export const generateStaticParams = placeholderParams("resourceId", "deploymentId")

export default function Page() {
  return <Screen />
}
