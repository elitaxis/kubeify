import { createFileRoute } from "@tanstack/react-router"
import { OrgCertificatesScreen } from "@/features/certs/certificates"

export const Route = createFileRoute("/_app/settings/certificates/")({
  staticData: { title: "Domains and certificates" },
  component: OrgCertificatesScreen,
})
