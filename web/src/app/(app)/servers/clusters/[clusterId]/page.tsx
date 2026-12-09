import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Cluster" }
export const generateStaticParams = placeholderParams("clusterId")

export default function Page() {
  return <Screen />
}
