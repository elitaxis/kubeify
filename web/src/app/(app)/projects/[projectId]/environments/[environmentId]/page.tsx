import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Environment settings" }
export const generateStaticParams = placeholderParams("projectId", "environmentId")

export default function Page() {
  return <Screen />
}
