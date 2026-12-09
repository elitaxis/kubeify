import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Deployment request" }
export const generateStaticParams = placeholderParams("requestId")

export default function Page() {
  return <Screen />
}
