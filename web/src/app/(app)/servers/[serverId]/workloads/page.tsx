import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Server workloads" }
export const generateStaticParams = placeholderParams("serverId")

export default function Page() {
  return <Screen />
}
