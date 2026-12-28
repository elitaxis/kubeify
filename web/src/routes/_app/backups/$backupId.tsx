import { createFileRoute } from "@tanstack/react-router"
import { BackupScreen } from "@/features/backups/backup-detail"
import { load } from "@/lib/data"

export const Route = createFileRoute("/_app/backups/$backupId")({
  staticData: { title: "Backup" },
  loader: (args) => load(args, `/backups/${args.params.backupId}`),
  component: Page,
})

function Page() {
  const { backupId } = Route.useParams()
  return <BackupScreen key={backupId} id={backupId} />
}
