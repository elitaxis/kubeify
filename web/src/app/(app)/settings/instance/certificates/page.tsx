import type { Metadata } from "next"
import { InstanceCertificatesScreen } from "@/features/certs/certificates"

export const metadata: Metadata = { title: "Certificates" }

export default function Page() {
  return <InstanceCertificatesScreen />
}
