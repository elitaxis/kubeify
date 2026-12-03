import type { Metadata } from "next"
import { OrgCertificatesScreen } from "@/features/certs/certificates"

export const metadata: Metadata = { title: "Certificates" }

export default function Page() {
  return <OrgCertificatesScreen />
}
