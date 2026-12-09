import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Project settings" }
export const generateStaticParams = placeholderParams("projectId")

export default function Page() {
  return <Screen />
}
