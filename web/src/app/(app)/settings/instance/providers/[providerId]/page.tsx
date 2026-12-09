import type { Metadata } from "next"
import { placeholderParams } from "@/lib/static-params"
import Screen from "./screen"

export const metadata: Metadata = { title: "Sign-in provider" }
export const generateStaticParams = placeholderParams("providerId")

export default function Page() {
  return <Screen />
}
