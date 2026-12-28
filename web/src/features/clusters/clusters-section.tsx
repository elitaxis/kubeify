import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { Disclosure } from "@/components/ui/disclosure"
import { TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, Segmented, SelectInput } from "@/components/ui/forms"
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
import { linkTo } from "@/lib/links"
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
        <DataTable label="Clusters" columns={columns} rows={clusters} rowKey={(c) => c.id} rowLink={(c) => linkTo({ to: "/servers/clusters/$clusterId", params: { clusterId: c.id } })} />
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

// Every problem with the kubeconfig (its context, a credential in it) shows at the one field, and one with the web
// router at the namespace of the cluster's own.
function importErrors(error: unknown) {
  const byField = fieldErrors(error)
  return {
    ...byField,
    kubeconfig: Object.entries(byField).find(([field]) => field.startsWith("kubeconfig"))?.[1],
    ingress_namespace: byField.ingress_namespace ?? byField.install_ingress,
  }
}

const networkFields = ["cluster_cidr", "service_cidr", "ingress_namespace", "ingress_class", "install_ingress"] as const

function ImportClusterDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const navigate = useNavigate()
  const form = useAppForm({
    defaultValues: { name: "", kubeconfig: "", context: "", install_ingress: true, ingress_namespace: "", ingress_class: "", cluster_cidr: "", service_cidr: "" },
    onSubmit: async ({ value }) => {
      const ingress = value.install_ingress
      const created = await api.post<ClusterDetail>("/clusters/import", {
        name: value.name.trim(),
        kubeconfig: value.kubeconfig,
        context: value.context.trim() || null,
        install_ingress: ingress,
        ingress_namespace: ingress ? null : value.ingress_namespace.trim() || null,
        ingress_class: ingress ? null : value.ingress_class.trim() || null,
        cluster_cidr: value.cluster_cidr.trim() || null,
        service_cidr: value.service_cidr.trim() || null,
      })
      await invalidate(CLUSTERS_KEY)
      announce(`Imported ${created.cluster.name}`)
      form.setFieldValue("kubeconfig", "")
      navigate({ to: "/servers/clusters/$clusterId", params: { clusterId: created.cluster.id } })
    },
  })
  const { name, kubeconfig, install_ingress: ingress } = useSelector(form.store, (state) => state.values)
  const networkProblem = useSelector(form.store, (state) => networkFields.some((field) => state.fieldMeta[field]?.errors.length))
  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        // What was typed stays for the next time; only the errors go.
        if (!next) form.setErrorMap({ onSubmit: { fields: {} } })
        onOpenChange(next)
      }}
      title="Import a cluster"
      description="Kubeify checks the cluster and what these credentials may do, then stores the kubeconfig encrypted. Its servers stay read-only here."
      submitLabel="Import"
      size="lg"
      submitDisabled={!name.trim() || !kubeconfig.trim()}
      onSubmit={() => submitDialog(form, { errorsFor: importErrors })}
    >
      <form.AppField name="name">{(field) => <field.Text label="Name" name="name" description="Lowercase letters, digits and “-”." autoComplete="off" spellCheck={false} />}</form.AppField>
      <form.AppField name="kubeconfig">
        {(field) => (
          <field.Code label="Kubeconfig" name="kubeconfig" description="Must hold a token or client certificate inline. Credentials that run a program, point to local files or use a proxy are refused." rows={8} />
        )}
      </form.AppField>
      <form.AppField name="context">{(field) => <field.Text label="Context" name="context" description="Leave empty for the current context." mono autoComplete="off" spellCheck={false} />}</form.AppField>
      <Disclosure title="Network options" summary={ingress ? "Kubeify installs its web router" : "Uses the cluster’s own web router"} defaultOpen={networkProblem}>
        <form.AppField name="cluster_cidr">
          {(field) => (
            <field.Text
              label="Network for apps (pod CIDR)"
              name="cluster_cidr"
              description="Detected automatically for k3s. Otherwise enter the cluster’s address range for apps, separated by commas for IPv4 and IPv6. Apps can’t reach it."
              mono
              autoComplete="off"
              spellCheck={false}
              placeholder="10.244.0.0/16"
            />
          )}
        </form.AppField>
        <form.AppField name="service_cidr">
          {(field) => (
            <field.Text
              label="Network for services (service CIDR)"
              name="service_cidr"
              description="Detected automatically for k3s and most clusters. Otherwise enter the cluster’s address range for services."
              mono
              autoComplete="off"
              spellCheck={false}
              placeholder="10.96.0.0/12"
            />
          )}
        </form.AppField>
        <form.AppField name="install_ingress">{(field) => <field.Switch label="Install Kubeify’s web router (Traefik)" />}</form.AppField>
        {ingress ? null : (
          <>
            <form.AppField name="ingress_namespace">
              {(field) => (
                <field.Text
                  label="Namespace of the cluster’s Traefik"
                  name="ingress_namespace"
                  description="Where the cluster’s own Traefik runs. It needs Traefik’s custom resources (traefik.io/v1alpha1) installed."
                  mono
                  autoComplete="off"
                  spellCheck={false}
                />
              )}
            </form.AppField>
            <form.AppField name="ingress_class">
              {(field) => <field.Text label="Ingress class name" name="ingress_class" description="The class this Traefik serves. Kubeify’s routes use it." mono autoComplete="off" spellCheck={false} />}
            </form.AppField>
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
  const navigate = useNavigate()
  const versions = useApi<K3sVersions>(open ? "/k3s-versions" : null)
  const clusters = useApi<Cluster[]>(open ? CLUSTERS_KEY : null)
  // The cluster's own networks can be refused, and have no field here.
  const [networkError, setNetworkError] = useState<string | undefined>()
  const form = useAppForm({
    defaultValues: {
      name: "",
      // Unchosen (null): the default one.
      version: null as string | null,
      nodes: {} as Record<string, Pick>,
      load_balancer: "servicelb" as "servicelb" | "metallb",
      metallb_addresses: "",
      longhorn: false,
    },
    onSubmit: async ({ value }) => {
      setNetworkError(undefined)
      try {
        const accepted = await api.post<OperationAccepted>("/clusters", {
          name: value.name.trim(),
          version,
          nodes: picked.map((s) => ({ server_id: s.id, role: value.nodes[s.id]?.role ?? "server" })),
          load_balancer: value.load_balancer,
          metallb_addresses: value.load_balancer === "metallb" ? value.metallb_addresses.split(/[\s,]+/).filter(Boolean) : [],
          longhorn: value.longhorn,
        })
        await invalidate(CLUSTERS_KEY)
        navigate({ to: "/servers/clusters/$clusterId", params: { clusterId: accepted.cluster_id } })
      } catch (caught) {
        const byField = fieldErrors(caught)
        setNetworkError(byField.cluster_cidr ?? byField.service_cidr)
        throw caught
      }
    },
  })
  const { name, version: chosenVersion, nodes: picks, load_balancer: lb } = useSelector(form.store, (state) => state.values)
  const balancerProblem = useSelector(form.store, (state) => Boolean(state.fieldMeta.load_balancer?.errors.length || state.fieldMeta.metallb_addresses?.errors.length))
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
        if (!next) {
          form.setErrorMap({ onSubmit: { fields: {} } })
          setNetworkError(undefined)
        }
        onOpenChange(next)
      }}
      title="Create a k3s cluster"
      description="Kubeify installs k3s, a lightweight Kubernetes, on the servers you choose. Cluster traffic stays on the private network."
      submitLabel="Create cluster"
      size="lg"
      submitDisabled={!name.trim() || picked.length === 0 || Boolean(sizeProblem)}
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="name">{(field) => <field.Text label="Name" name="name" description="Lowercase letters, digits and “-”." autoComplete="off" spellCheck={false} />}</form.AppField>
      <form.AppField name="version">
        {(field) => (
          <field.Box label="Version">
            <SelectInput
              name="version"
              value={version}
              onValueChange={(value) => field.handleChange(value)}
              options={(versions.data?.versions ?? []).map((v) => ({ value: v, label: v === versions.data?.default ? `${v} (default)` : v }))}
            />
          </field.Box>
        )}
      </form.AppField>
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
                    onCheckedChange={(checked: boolean) => form.setFieldValue("nodes", { ...picks, [s.id]: { ...pick, selected: checked } })}
                  />
                  <Segmented
                    aria-label={`Role of ${s.name}`}
                    value={pick.role}
                    disabled={!pick.selected}
                    onValueChange={(value) => form.setFieldValue("nodes", { ...picks, [s.id]: { ...pick, role: value === "agent" ? "agent" : "server" } })}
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
        <form.AppField name="nodes">
          {(field) =>
            field.state.meta.errors[0] ? (
              <p className={styles.error} role="alert">
                {field.state.meta.errors[0]}
              </p>
            ) : null
          }
        </form.AppField>
        {inCluster ? <p className={styles.hint}>Servers that are already in a cluster can’t be added.</p> : null}
      </fieldset>
      <Disclosure title="Network options" summary={lb === "metallb" ? "MetalLB" : "ServiceLB"} defaultOpen={balancerProblem}>
        <form.AppField name="load_balancer">
          {(field) => (
            <field.Segments
              label="Load balancer"
              name="load_balancer"
              options={[
                { value: "servicelb", label: "ServiceLB (the servers’ own addresses)" },
                { value: "metallb", label: "MetalLB (a pool of addresses)" },
              ]}
            />
          )}
        </form.AppField>
        {lb === "metallb" ? (
          <form.AppField name="metallb_addresses">
            {(field) => <field.Text label="Address ranges" name="metallb_addresses" description="CIDRs or ranges like 10.0.0.200-10.0.0.220, separated by commas." mono autoComplete="off" spellCheck={false} />}
          </form.AppField>
        ) : null}
      </Disclosure>
      <form.AppField name="longhorn">{(field) => <field.Switch label="Install replicated storage (Longhorn)" description="Servers need open-iscsi installed." />}</form.AppField>
      {networkError ? <Notice tone="danger" title="Network settings">{networkError}</Notice> : null}
    </TaskDialog>
  )
}
