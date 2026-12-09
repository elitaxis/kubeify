import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Backup" }
export const generateStaticParams = placeholderParams("backupId")

export default function Page() {
  return <Screen />
}
