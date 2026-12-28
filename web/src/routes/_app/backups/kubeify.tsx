import { createFileRoute } from "@tanstack/react-router"
import { SelfBackupScreen } from "@/features/backups/self-backup"

export const Route = createFileRoute("/_app/backups/kubeify")({
  staticData: { title: "Kubeify backups" },
  component: SelfBackupScreen,
})
