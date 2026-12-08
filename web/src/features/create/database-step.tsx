"use client"

import { Radio, RadioGroup } from "@ui-sdk/react/radio"
import { Database } from "lucide-react"
import { useEffect, useMemo, useState, type FormEvent } from "react"
import { DetailList } from "@/components/ui/detail-list"
import { Segmented } from "@/components/ui/forms"
import { SkeletonLines } from "@/components/ui/skeleton"
import { notify } from "@/components/ui/toast"
import { errorAt } from "@/features/resources/spec-fields"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import type { Catalogue, DatabaseView } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { slugify } from "@/lib/format"
import type { StepContext } from "./context"
import { freeName } from "./model"
import { EnvironmentSelect, FlowFooter, StepHead, readOnlyScroll } from "./parts"
import styles from "./create.module.css"

const defaultNames: Record<string, string> = { postgres: "postgres", mysql: "mysql", mariadb: "mariadb", mongodb: "mongo", redis: "redis", valkey: "valkey" }

export function DatabaseStep({ ctx, engine: wanted, onEngine }: { ctx: StepContext; engine: string | null; onEngine: (engine: string) => void }) {
  const { flow, environment } = ctx
  const catalogue = useApi<Catalogue>("/databases/catalogue")
  const engines = useMemo(() => catalogue.data?.engines ?? [], [catalogue.data])
  const taken = useMemo(() => ctx.resources.map((item) => item.slug), [ctx.resources])
  const engine = engines.find((item) => item.engine === wanted) ?? engines[0]
  // The engine shown is always the one in the URL, so a reload or a shared link shows the same.
  useEffect(() => {
    if (engines[0] && !engines.some((item) => item.engine === wanted)) onEngine(engines[0].engine)
  }, [engines, wanted, onEngine])
  const defaultVersion = engine?.versions.find((item) => item.default)?.version ?? engine?.versions[0]?.version ?? null
  const [version, setVersion] = useState<{ engine: string; value: string } | null>(null)
  const chosenVersion = version && version.engine === engine?.engine ? version.value : defaultVersion
  const [name, setName] = useState<{ engine: string | null; value: string; touched: boolean }>({ engine: null, value: "", touched: false })
  // The name follows the engine until it's typed in.
  const currentName = name.touched || name.engine === (engine?.engine ?? null) ? name.value : engine ? freeName(defaultNames[engine.engine] ?? engine.engine, taken) : ""
  const created = Boolean(flow.state.bound)
  // Chosen in the list already (`&engine=`): one line with the version beside it; the cards only to change it.
  const [picking, setPicking] = useState(!wanted)

  const { setGhost } = ctx
  useEffect(() => {
    setGhost(created || !engine ? null : { name: currentName.trim() || engine.engine, kind: "database", meta: `${engine.engine}:${chosenVersion ?? ""}`, status: "Starts when you create it" })
  }, [setGhost, created, currentName, engine, chosenVersion])
  useEffect(() => () => setGhost(null), [setGhost])

  const blocked = !ctx.can.create ? `You can’t add resources to ${environment.name}.` : !engine ? "Loading the engines…" : !currentName.trim() ? "Give it a name." : null
  const label = `Create ${currentName.trim() || "database"}`
  const summary = !ctx.can.deploy
    ? `Creates it in ${environment.name}. Starting it needs deploy:create; someone who has it deploys it.`
    : environment.protected
      ? `Creates it in ${environment.name}; its first deploy waits for approval.`
      : "Starts right away. Nothing to build: it pulls a pinned image."

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (blocked || !engine || flow.state.phase === "running" || created) return
    let refused: string | null = null
    const finalName = currentName.trim()
    const done = await flow.start({
      orgId: ctx.project.org_id,
      environmentId: environment.id,
      environmentName: environment.name,
      name: finalName,
      deploy: false,
      create: async () => {
        const database = await api.post<DatabaseView>(`/environments/${environment.id}/databases`, {
          engine: engine.engine,
          version: chosenVersion,
          name: finalName,
          // Creating with its first deploy needs deploy:create as well.
          deploy: ctx.can.deploy,
        })
        refused = database.deploy_refused?.message ?? null
        return database
      },
    })
    if (!done) return
    if (refused) notify.warning(`Created ${finalName}, not deployed`, { description: refused })
    else if (ctx.can.deploy && environment.protected) notify.success(`Created ${finalName}`, { description: "Its first deploy waits for approval." })
    ctx.finish(done.bound, done.outcome, { tab: "overview" })
  }

  const slug = slugify(currentName) || "postgres"
  return (
    <form className={styles.form} data-add-form="" noValidate onSubmit={submit}>
      <div className={styles.formScroll} {...readOnlyScroll(created)}>
        <fieldset className={styles.formBody} disabled={created}>
        <legend className="visually-hidden">New database</legend>
        <StepHead
          icon={Database}
          name={currentName}
          onName={(value) => setName({ engine: engine?.engine ?? null, value, touched: true })}
          nameError={errorAt(flow.state.fieldErrors, "name") ?? errorAt(flow.state.fieldErrors, "slug")}
          placeholder="postgres"
        >
          {engine ? (
            <span className={styles.source}>
              <Database aria-hidden="true" />
              {engine.label} {chosenVersion}
            </span>
          ) : null}
          <EnvironmentSelect environments={ctx.environments} current={environment} onSelect={ctx.switchEnvironment} />
        </StepHead>
        {catalogue.error ? (
          <LoadError error={catalogue.error} onRetry={() => catalogue.reload()} what="the database catalogue" />
        ) : !catalogue.data ? (
          <SkeletonLines lines={4} label="Loading engines…" />
        ) : (
          <>
            {!picking && engine ? (
              <div className={styles.block}>
                <h3 className={styles.blockTitle} id="engine-label">
                  Engine <span className={styles.quiet}>Images pinned by digest</span>
                </h3>
                <div className={styles.engineLine}>
                  <span className={styles.engineChosen}>{engine.label}</span>
                  {engine.versions.length > 1 ? (
                    <Segmented
                      aria-label={`${engine.label} version`}
                      value={chosenVersion}
                      onValueChange={(next: string | null) => next && setVersion({ engine: engine.engine, value: next })}
                      options={engine.versions.map((item) => ({ value: item.version, label: item.version }))}
                    />
                  ) : (
                    <span className="mono">{chosenVersion}</span>
                  )}
                  <button type="button" className={`link ${styles.engineChange}`} onClick={() => setPicking(true)}>
                    Change<span className="visually-hidden"> engine</span>
                  </button>
                </div>
              </div>
            ) : null}
            {picking ? (
            <div className={styles.block}>
              <h3 className={styles.blockTitle} id="engine-label">
                Engine <span className={styles.quiet}>Images pinned by digest</span>
              </h3>
              <RadioGroup<string>
                aria-labelledby="engine-label"
                value={engine?.engine ?? null}
                onValueChange={(next) => next && onEngine(next)}
                className={styles.engines}
              >
                {engines.map((item) => (
                  <Radio key={item.engine} value={item.engine} className={styles.engine}>
                    <span className={styles.engineName}>{item.label}</span>
                    <span className={`${styles.engineVersion} mono`}>{item.versions.find((entry) => entry.default)?.version ?? item.versions[0]?.version}</span>
                    <span className={styles.engineMeta}>
                      Port {item.port} · {item.backup_method}
                    </span>
                  </Radio>
                ))}
              </RadioGroup>
            </div>
            ) : null}
            {picking && engine && engine.versions.length > 1 ? (
              <div className={styles.block}>
                <h3 className={styles.blockTitle} id="version-label">
                  Version
                </h3>
                <Segmented
                  aria-labelledby="version-label"
                  value={chosenVersion}
                  onValueChange={(next: string | null) => next && setVersion({ engine: engine.engine, value: next })}
                  options={engine.versions.map((item) => ({ value: item.version, label: item.default ? `${item.version} default` : item.version }))}
                />
              </div>
            ) : null}
            {engine ? (
              <div className={styles.block}>
                <h3 className={styles.blockTitle}>What you get</h3>
                <DetailList
                  label="What you get"
                  items={[
                    { term: "Host", value: <span className="mono">{`${slug}:${engine.port}`}</span> },
                    { term: "Connect", value: "A reference to paste into other resources’ variables, shown once it exists" },
                    { term: "Data", value: "A private volume" },
                    { term: "Backups", value: <><span className="mono">{engine.backup_method}</span> on the environment’s backup schedule</> },
                    { term: "Public", value: "Off. Expose it later from its Settings." },
                  ]}
                />
              </div>
            ) : null}
          </>
        )}
      </fieldset>
      </div>
      <FlowFooter flow={flow.state} action={{ label, icon: "create", blocked, summary }} more={ctx.more({ kind: "database", name: currentName.trim(), engine: engine?.engine, version: chosenVersion })} environment={environment.name} />
    </form>
  )
}
