import { createFileRoute } from "@tanstack/react-router"
import { CertificateScreen } from "@/features/certs/certificate-detail"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/settings/certificates/$certificateId")({
  staticData: { title: "Certificate" },
  loader: (args) => load(args, `/certificates/${args.params.certificateId}`),
  component: Page,
})

function Page() {
  const { certificateId } = Route.useParams()
  return <CertificateScreen key={certificateId} id={certificateId} />
}
