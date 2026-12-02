import type { Metadata } from "next"
import { DeployLogMock } from "@/gallery/screens/deploy-log"

export const metadata: Metadata = { title: "Deploy #1483 (mock)" }

export default function MockPage() {
  return <DeployLogMock />
}
