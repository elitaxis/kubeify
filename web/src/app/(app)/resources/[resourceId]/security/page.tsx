import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Security" }
export const generateStaticParams = placeholderParams("resourceId")

export default function Page() {
  return <Screen />
}
