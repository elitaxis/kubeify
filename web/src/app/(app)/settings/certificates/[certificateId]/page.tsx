import type { Metadata } from "next"
import { CertificateScreen } from "@/features/certs/certificate-detail"

export const metadata: Metadata = { title: "Certificate" }

export default async function Page({ params }: PageProps<"/settings/certificates/[certificateId]">) {
  const { certificateId } = await params
  return <CertificateScreen id={certificateId} />
}
