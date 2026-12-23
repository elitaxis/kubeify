"use client"

import type { Route } from "next"
import { useRouter } from "next/navigation"
import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { Disclosure } from "@/components/ui/disclosure"
import { TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, Segmented, SelectInput, SwitchField, TextInput, CodeEditor } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { Cluster, ClusterDetail, K3sVersions, NodeRole, OperationAccepted, Server } from "@/lib/api/types"
import { invalidate, useApi, usePolling } from "@/lib/data"
import { plural } from "@/lib/format"
import { CLUSTERS_KEY, clusterStatus, kindLabel, POLL_MS, version } from "./model"
import styles from "./clusters.module.css"

const columns: readonly Column<Cluster>[] = [
  {
    key: "name",
    header: "Cluster",
    cell: (c) => <StackedCell primary={c.name} secondary={kindLabel(c)} />,
    sortValue: (c) => c.name,
  },
  {
    key: "status",
    header: "Status",
    cell: (c) => {
      const s = clusterStatus(c)
      return <Status tone={s.tone} label={s.label} />
    },
  },
  { key: "version", header: "Version", cell: (c) => version(c) ?? "–", mono: true, hideOnNarrow: true },
  { key: "envs", header: "Environments", cell: (c) => c.environment_count, align: "end", hideOnNarrow: true },
]

export type ClusterDialog = "create" | "import"

export function useClusters() {
  const list = useApi<Cluster[]>(CLUSTERS_KEY)
  usePolling(CLUSTERS_KEY, POLL_MS * 2)
  return list
}

// The Clusters part of the Servers area: Kubernetes clusters Kubeify provisioned on these servers, or imported.
// A Docker-only install has none, so it shows nothing; the Servers page's More actions menu offers both then.
export function ClustersSection({ list, canManage, onDialog }: { list: ReturnType<typeof useClusters>; canManage: boolean; onDialog: (dialog: ClusterDialog) => void }) {
  const clusters = list.data ?? []
  if (!list.error && clusters.length === 0) return null
  return (
    <Section
      id="clusters"
      title="Clusters"
      actions={
        canManage ? (
          <span className={styles.actions}>
            <Button size="sm" onClick={() => onDialog("import")}>
              Import cluster
            </Button>
            <Button size="sm" onClick={() => onDialog("create")}>
              Create cluster
            </Button>
          </span>
        ) : undefined
      }
    >
      {list.error && !list.data ? (
        <LoadError error={list.error} onRetry={() => list.reload()} what="clusters" />
      ) : (
        <DataTable label="Clusters" columns={columns} rows={clusters} rowKey={(c) => c.id} rowHref={(c) => `/servers/clusters/${c.id}` as Route} />
      )}
    </Section>
  )
}

// Create and import, opened from the section's buttons or the Servers page's More actions menu.
export function ClusterDialogs({ dialog, onDialogChange, servers }: { dialog: ClusterDialog | null; onDialogChange: (dialog: ClusterDialog | null) => void; servers: readonly Server[] }) {
  return (
    <>
      <ImportClusterDialog open={dialog === "import"} onOpenChange={(open) => onDialogChange(open ? "import" : null)} />
      <CreateClusterDialog open={dialog === "create"} onOpenChange={(open) => onDialogChange(open ? "create" : null)} servers={servers} />
    </>
  )
}

function ImportClusterDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const router = useRouter()
  const [name, setName] = useState("")
  const [kubeconfig, setKubeconfig] = useState("")
  const [context, setContext] = useState("")
  const [ingress, setIngress] = useState(true)
  const [ingressNamespace, setIngressNamespace] = useState("")
  const [ingressClass, setIngressClass] = useState("")
  const [clusterCidr, setClusterCidr] = useState("")
  const [serviceCidr, setServiceCidr] = useState("")
  const [errors, setErrors] = useState<Record<string, string>>({})
  const kubeconfigError = Object.entries(errors).find(([field]) => field.startsWith("kubeconfig"))?.[1]
  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setErrors({})
        onOpenChange(next)
      }}
      title="Import a cluster"
      description="Kubeify checks the cluster and what these credentials may do, then stores the kubeconfig encrypted. Its servers stay read-only here."
      submitLabel="Import"
      size="lg"
      submitDisabled={!name.trim() || !kubeconfig.trim()}
      onSubmit={async () => {
        setErrors({})
        try {
          const created = await api.post<ClusterDetail>("/clusters/import", {
            name: name.trim(),
            kubeconfig,
            context: context.trim() || null,
            install_ingress: ingress,
            ingress_namespace: ingress ? null : ingressNamespace.trim() || null,
            ingress_class: ingress ? null : ingressClass.trim() || null,
            cluster_cidr: clusterCidr.trim() || null,
            service_cidr: serviceCidr.trim() || null,
          })
          await invalidate(CLUSTERS_KEY)
          announce(`Imported ${created.cluster.name}`)
          setKubeconfig("")
          router.push(`/servers/clusters/${created.cluster.id}` as Route)
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return { refused: caught }
        }
      }}
    >
      <FormField label="Name" name="name" error={errors.name} description="Lowercase letters, digits and “-”.">
        <TextInput value={name} onValueChange={(value: string) => setName(value)} autoComplete="off" spellCheck={false} />
      </FormField>
      <FormField label="Kubeconfig" name="kubeconfig" error={kubeconfigError} description="Must hold a token or client certificate inline. Credentials that run a program, point to local files or use a proxy are refused.">
        <CodeEditor rows={8} value={kubeconfig} onChange={(event) => setKubeconfig(event.target.value)} name="kubeconfig" />
      </FormField>
      <FormField label="Context" name="context" error={errors.context} description="Leave empty for the current context.">
        <TextInput value={context} onValueChange={(value: string) => setContext(value)} mono autoComplete="off" spellCheck={false} />
      </FormField>
      <Disclosure
        title="Network options"
        summary={ingress ? "Kubeify installs its web router" : "Uses the cluster’s own web router"}
        defaultOpen={Boolean(errors.cluster_cidr || errors.service_cidr || errors.ingress_namespace || errors.ingress_class || errors.install_ingress)}
      >
        <FormField
          label="Network for apps (pod CIDR)"
          name="cluster_cidr"
          error={errors.cluster_cidr}
          description="Detected automatically for k3s. Otherwise enter the cluster’s address range for apps, separated by commas for IPv4 and IPv6. Apps can’t reach it."
        >
          <TextInput value={clusterCidr} onValueChange={(value: string) => setClusterCidr(value)} mono autoComplete="off" spellCheck={false} placeholder="10.244.0.0/16" />
        </FormField>
        <FormField
          label="Network for services (service CIDR)"
          name="service_cidr"
          error={errors.service_cidr}
          description="Detected automatically for k3s and most clusters. Otherwise enter the cluster’s address range for services."
        >
          <TextInput value={serviceCidr} onValueChange={(value: string) => setServiceCidr(value)} mono autoComplete="off" spellCheck={false} placeholder="10.96.0.0/12" />
        </FormField>
        <SwitchField label="Install Kubeify’s web router (Traefik)" checked={ingress} onCheckedChange={(checked: boolean) => setIngress(checked)} />
        {ingress ? null : (
          <>
            <FormField
              label="Namespace of the cluster’s Traefik"
              name="ingress_namespace"
              error={errors.ingress_namespace ?? errors.install_ingress}
              description="Where the cluster’s own Traefik runs. It needs Traefik’s custom resources (traefik.io/v1alpha1) installed."
            >
              <TextInput value={ingressNamespace} onValueChange={(value: string) => setIngressNamespace(value)} mono autoComplete="off" spellCheck={false} />
            </FormField>
            <FormField label="Ingress class name" name="ingress_class" error={errors.ingress_class} description="The class this Traefik serves. Kubeify’s routes use it.">
              <TextInput value={ingressClass} onValueChange={(value: string) => setIngressClass(value)} mono autoComplete="off" spellCheck={false} />
            </FormField>
          </>
        )}
      </Disclosure>
    </TaskDialog>
  )
}

interface Pick {
  selected: boolean
  role: NodeRole
}

export function CreateClusterDialog({
  open,
  onOpenChange,
  servers,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  servers: readonly Server[]
}) {
  const router = useRouter()
  const versions = useApi<K3sVersions>(open ? "/k3s-versions" : null)
  const clusters = useApi<Cluster[]>(open ? CLUSTERS_KEY : null)
  const [name, setName] = useState("")
  const [chosenVersion, setVersion] = useState<string | null>(null)
  const [picks, setPicks] = useState<Record<string, Pick>>({})
  const [lb, setLb] = useState<"servicelb" | "metallb">("servicelb")
  const [ranges, setRanges] = useState("")
  const [longhorn, setLonghorn] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const online = useMemo(() => servers.filter((s) => s.status === "online"), [servers])
  const picked = online.filter((s) => picks[s.id]?.selected)
  const controlPlane = picked.filter((s) => (picks[s.id]?.role ?? "server") === "server").length
  const sizeProblem =
    picked.length === 0
      ? undefined
      : controlPlane === 0
        ? "Choose at least one manager server."
        : controlPlane === 2
          ? "Two managers aren’t safer than one: if either fails, the cluster stops. Use one, or three or more."
          : undefined
  const version = chosenVersion ?? versions.data?.default ?? null
  const inCluster = clusters.data && clusters.data.length > 0
  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setErrors({})
        onOpenChange(next)
      }}
      title="Create a k3s cluster"
      description="Kubeify installs k3s, a lightweight Kubernetes, on the servers you choose. Cluster traffic stays on the private network."
      submitLabel="Create cluster"
      size="lg"
      submitDisabled={!name.trim() || picked.length === 0 || Boolean(sizeProblem)}
      onSubmit={async () => {
        setErrors({})
        try {
          const accepted = await api.post<OperationAccepted>("/clusters", {
            name: name.trim(),
            version,
            nodes: picked.map((s) => ({ server_id: s.id, role: picks[s.id]?.role ?? "server" })),
            load_balancer: lb,
            metallb_addresses: lb === "metallb" ? ranges.split(/[\s,]+/).filter(Boolean) : [],
            longhorn,
          })
          await invalidate(CLUSTERS_KEY)
          router.push(`/servers/clusters/${accepted.cluster_id}` as Route)
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors(byField)
          return { refused: caught }
        }
      }}
    >
      <FormField label="Name" name="name" error={errors.name} description="Lowercase letters, digits and “-”.">
        <TextInput value={name} onValueChange={(value: string) => setName(value)} autoComplete="off" spellCheck={false} />
      </FormField>
      <FormField label="Version" name="version" error={errors.version}>
        <SelectInput
          value={version}
          onValueChange={(value) => setVersion(value)}
          options={(versions.data?.versions ?? []).map((v) => ({ value: v, label: v === versions.data?.default ? `${v} (default)` : v }))}
        />
      </FormField>
      <fieldset className={styles.fieldset}>
        <legend className={styles.legend}>Servers</legend>
        {online.length === 0 ? (
          <p className={styles.hint}>No server is online. Add a server first.</p>
        ) : (
          <ul className={styles.picks}>
            {online.map((s) => {
              const pick = picks[s.id] ?? { selected: false, role: s.is_control_plane ? "server" : "agent" }
              return (
                <li key={s.id} className={styles.pick}>
                  <CheckboxField
                    label={s.name}
                    description={s.is_control_plane ? "Runs the main Kubeify server" : undefined}
                    checked={pick.selected}
                    onCheckedChange={(checked: boolean) => setPicks({ ...picks, [s.id]: { ...pick, selected: checked } })}
                  />
                  <Segmented
                    aria-label={`Role of ${s.name}`}
                    value={pick.role}
                    disabled={!pick.selected}
                    onValueChange={(value) => setPicks({ ...picks, [s.id]: { ...pick, role: value === "agent" ? "agent" : "server" } })}
                    options={[
                      { value: "server", label: "Manager" },
                      { value: "agent", label: "Worker" },
                    ]}
                  />
                </li>
              )
            })}
          </ul>
        )}
        {sizeProblem ? (
          <p className={styles.error} role="alert">
            {sizeProblem}
          </p>
        ) : picked.length > 0 ? (
          <p className={styles.hint}>
            {plural(picked.length, "server")}.{" "}
            {controlPlane >= 3 ? "The cluster keeps running if one manager is lost." : "One manager: the cluster stops if it fails."}
          </p>
        ) : null}
        {errors.nodes ? (
          <p className={styles.error} role="alert">
            {errors.nodes}
          </p>
        ) : null}
        {inCluster ? <p className={styles.hint}>Servers that are already in a cluster can’t be added.</p> : null}
      </fieldset>
      <Disclosure title="Network options" summary={lb === "metallb" ? "MetalLB" : "ServiceLB"} defaultOpen={Boolean(errors.load_balancer || errors.metallb_addresses)}>
        <FormField label="Load balancer" name="load_balancer" error={errors.load_balancer}>
          <Segmented
            aria-label="Load balancer"
            value={lb}
            onValueChange={(value) => setLb(value === "metallb" ? "metallb" : "servicelb")}
            options={[
              { value: "servicelb", label: "ServiceLB (the servers’ own addresses)" },
              { value: "metallb", label: "MetalLB (a pool of addresses)" },
            ]}
          />
        </FormField>
        {lb === "metallb" ? (
          <FormField label="Address ranges" name="metallb_addresses" error={errors.metallb_addresses} description="CIDRs or ranges like 10.0.0.200-10.0.0.220, separated by commas.">
            <TextInput value={ranges} onValueChange={(value: string) => setRanges(value)} mono autoComplete="off" spellCheck={false} />
          </FormField>
        ) : null}
      </Disclosure>
      <SwitchField
        label="Install replicated storage (Longhorn)"
        description="Servers need open-iscsi installed."
        checked={longhorn}
        onCheckedChange={(checked: boolean) => setLonghorn(checked)}
      />
      {errors.cluster_cidr || errors.service_cidr ? <Notice tone="danger" title="Network settings">{errors.cluster_cidr ?? errors.service_cidr}</Notice> : null}
    </TaskDialog>
  )
}
