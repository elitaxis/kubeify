import type { Metadata } from "next"
import { Suspense } from "react"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Resource backups" }
export const generateStaticParams = placeholderParams("resourceId")

export default function Page() {
  return (
    <Suspense>
      <Screen />
    </Suspense>
  )
}
