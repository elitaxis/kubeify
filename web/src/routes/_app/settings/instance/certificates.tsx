import { createFileRoute } from "@tanstack/react-router"
import { InstanceCertificatesScreen } from "@/features/certs/certificates"

export const Route = createFileRoute("/_app/settings/instance/certificates")({
  staticData: { title: "Certificates" },
  component: InstanceCertificatesScreen,
})
