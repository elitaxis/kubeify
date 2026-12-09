"use client"

import { CertificateScreen } from "@/features/certs/certificate-detail"
import { useRouteParams } from "@/lib/route-params"

// The ids come from the address, not from the build (one page serves every id; see static-params).
export default function Screen() {
  const { certificateId } = useRouteParams("/settings/certificates/[certificateId]")
  return <CertificateScreen key={certificateId} id={certificateId} />
}
