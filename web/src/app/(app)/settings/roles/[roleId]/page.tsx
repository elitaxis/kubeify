import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Role" }
export const generateStaticParams = placeholderParams("roleId")

export default function Page() {
  return <Screen />
}
