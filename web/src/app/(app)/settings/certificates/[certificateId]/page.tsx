import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Certificate" }
export const generateStaticParams = placeholderParams("certificateId")

export default function Page() {
  return <Screen />
}
