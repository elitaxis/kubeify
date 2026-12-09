import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Runtime policy and quota" }
export const generateStaticParams = placeholderParams("projectId")

export default function Page() {
  return <Screen />
}
