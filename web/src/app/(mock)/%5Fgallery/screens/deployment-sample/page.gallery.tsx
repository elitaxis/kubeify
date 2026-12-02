import type { Metadata } from "next"
import { DeploymentSample } from "@/gallery/screens/resource-sample"

export const metadata: Metadata = { title: "Deploy #1483 (sample data)" }

export default function SamplePage() {
  return <DeploymentSample />
}
