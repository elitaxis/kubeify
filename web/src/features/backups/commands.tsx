import { Archive, HardDrive, ShieldCheck } from "lucide-react"
import { useMemo } from "react"
import { useRegisterCommands, type PaletteGroup } from "@/components/command/registry"
import { backupRoutes } from "./model"

export function useBackupCommands({ canAddDestination, instanceAdmin }: { canAddDestination: boolean; instanceAdmin: boolean }) {
  const group = useMemo<PaletteGroup>(
    () => ({
      id: "backups",
      label: "Backups",
      order: 16,
      commands: [
        { kind: "link", id: "backups:overview", label: "Backups overview", link: backupRoutes.overview, icon: Archive, keywords: ["restore", "history", "failed", "missed"] },
        ...(canAddDestination
          ? [{ kind: "link" as const, id: "backups:add-destination", label: "Add backup destination", link: backupRoutes.addDestination, icon: HardDrive, keywords: ["s3", "sftp", "r2", "b2", "minio", "storage"] }]
          : []),
        ...(instanceAdmin
          ? [{ kind: "link" as const, id: "backups:kubeify", label: "Kubeify’s own backups", link: backupRoutes.kubeify, icon: ShieldCheck, keywords: ["self-backup", "recovery key", "disaster recovery"] }]
          : []),
      ],
    }),
    [canAddDestination, instanceAdmin],
  )
  useRegisterCommands(group)
}
