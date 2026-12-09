import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "GitHub app" }
export const generateStaticParams = placeholderParams("appId")

export default function Page() {
  return <Screen />
}
