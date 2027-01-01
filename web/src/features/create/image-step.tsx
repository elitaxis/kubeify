import { useSelector } from "@tanstack/react-form"
import { useEffect, useMemo, useState, type FormEvent } from "react"
import { useAppForm } from "@/components/ui/app-form"
import { ImageTagField } from "@/features/resources/image-tag-field"
import { imageUpdateChange } from "@/features/resources/image-tag"
import { errorAt } from "@/features/resources/spec-fields"
import { shortImage } from "@/features/canvas/model"
import { api } from "@/lib/api"
import type { Resource } from "@/lib/api/types"
import type { StepContext } from "./context"
import { plainVariables, variablesKey } from "./flow"
import { deploySummary } from "./context"
import { freeName } from "./model"
import { EnvironmentSelect, FlowFooter, Fold, ServerFold, StepHead, VariablesFold, readOnlyScroll } from "./parts"
import styles from "./create.module.css"

// "ghcr.io/imgproxy/imgproxy:v3.27.2" → "imgproxy".
function nameFromImage(image: string): string {
  const base = image.trim().split("@")[0]!
  const last = base.slice(base.lastIndexOf("/") + 1)
  return last.split(":")[0] ?? ""
}

export function ImageStep({ ctx }: { ctx: StepContext }) {
  const { flow, environment } = ctx
  const taken = useMemo(() => ctx.resources.map((item) => item.slug), [ctx.resources])
  // The form holds what's typed; sending it, its errors and Resume are the flow's.
  const form = useAppForm({
    defaultValues: { name: "", image: "", image_updates: false, container_port: "", registry: { server: "", username: "", password: "" }, variables: "", server_id: "auto" },
  })
  const { name, image, image_updates: automatic, container_port: port, registry, variables, server_id: server } = useSelector(form.store, (state) => state.values)
  const canWatch = ctx.can.deploy && ctx.can.update
  const updates = canWatch ? imageUpdateChange(image, automatic) : undefined
  const [nameTouched, setNameTouched] = useState(false)
  const created = Boolean(flow.state.bound)
  const portNumber = port.trim() ? Number(port.trim()) : null
  const portInvalid = portNumber !== null && (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535)

  const { setGhost } = ctx
  useEffect(() => {
    setGhost(created ? null : { name: name.trim() || "new image", kind: portNumber ? "app" : "service", meta: image.trim() ? shortImage(image.trim()) : "image", status: "Not deployed yet" })
  }, [setGhost, created, name, image, portNumber])
  useEffect(() => () => setGhost(null), [setGhost])

  const summary = deploySummary(name.trim(), ctx, "then pulls and starts it")
  const blocked = !ctx.can.create
    ? `You can’t add resources to ${environment.name}.`
    : !image.trim()
      ? "Enter an image to deploy."
      : portInvalid
        ? "The port is a number from 1 to 65535."
        : !name.trim()
          ? "Give it a name to deploy."
          : null
  const vars = plainVariables(variables)
  const varsEditable = flow.state.refusedVariables !== null
  const resumeBlocked = varsEditable && variablesKey(vars) === flow.state.refusedVariables ? "Correct the variables to resume." : null

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (flow.state.phase === "running") return
    if (flow.state.phase === "failed" && flow.state.bound) {
      const done = await flow.resume(flow.state.failed === "variables" ? { variables: vars } : {})
      if (done) ctx.finish(done.bound, done.outcome)
      return
    }
    if (blocked) return
    const finalName = name.trim()
    const done = await flow.start({
      orgId: ctx.project.org_id,
      environmentId: environment.id,
      environmentName: environment.name,
      name: finalName,
      variables: vars,
      deploy: ctx.can.deploy,
      create: () =>
        api.post<Resource>(`/environments/${environment.id}/resources`, {
          // Without a port it takes no traffic, like a worker.
          kind: portNumber ? "app" : "service",
          name: finalName,
          slug: null,
          placement: server === "auto" ? {} : { server_id: server },
          spec: { source: { type: "image", image: image.trim() }, ports: portNumber ? [{ container_port: portNumber }] : [] },
          image_updates: updates,
          registry: registry.username.trim() ? { username: registry.username.trim(), password: registry.password, server: registry.server.trim() || null } : null,
        }),
    })
    if (done) ctx.finish(done.bound, done.outcome)
  }

  return (
    <form className={styles.form} data-add-form="" noValidate onSubmit={submit}>
      <div className={styles.formScroll} {...readOnlyScroll(created && !varsEditable)}>
        <div className={styles.formBody}>
        <fieldset className={styles.group} disabled={created}>
        <legend className="visually-hidden">Run a Docker image</legend>
        <StepHead
          name={name}
          onName={(value) => {
            setNameTouched(true)
            form.setFieldValue("name", value)
          }}
          nameError={errorAt(flow.state.fieldErrors, "name") ?? errorAt(flow.state.fieldErrors, "slug")}
          placeholder="imgproxy"
        >
          <EnvironmentSelect environments={ctx.environments} current={environment} onSelect={ctx.switchEnvironment} />
        </StepHead>
        <form.AppField
          name="image"
          listeners={{
            onChange: ({ value }) => {
              if (!nameTouched) form.setFieldValue("name", nameFromImage(value) ? freeName(nameFromImage(value), taken) : "")
            },
          }}
        >
          {(field) => (
            <field.Text
              label="Image"
              description="Use a tag such as :latest or add @sha256:… to pin one build."
              error={errorAt(flow.state.fieldErrors, "source/image") ?? errorAt(flow.state.fieldErrors, "image_updates/enabled")}
              mono
              placeholder="ghcr.io/imgproxy/imgproxy:v3.27.2"
              spellCheck={false}
              autoCapitalize="off"
              name="image"
              data-add-autofocus=""
            />
          )}
        </form.AppField>
        <ImageTagField
          image={image}
          enabled={canWatch && automatic}
          disabled={created || !canWatch}
          onChange={(enabled, next) => {
            if (next !== image) form.setFieldValue("image", next)
            form.setFieldValue("image_updates", enabled)
          }}
        />
        <div className={styles.narrow}>
          <form.AppField name="container_port">
            {(field) => (
              <field.Text
                label="Port (optional)"
                description="The port the app listens on. Leave empty if it receives no traffic, like a background worker."
                error={portInvalid ? "A number from 1 to 65535." : errorAt(flow.state.fieldErrors, "ports/0/container_port")}
                mono
                inputMode="numeric"
                placeholder="8080"
                name="port"
              />
            )}
          </form.AppField>
        </div>
        </fieldset>
        <div className={styles.folds}>
        <fieldset className={styles.group} disabled={created}>
        <Fold title="Registry sign-in" summary={registry.username.trim() ? registry.username.trim() : "Only for private images"}>
          <div className={styles.pair}>
            <form.AppField name="registry.server">
              {(field) => <field.Text label="Registry" description="Leave empty to use the image’s own registry." mono placeholder="ghcr.io" spellCheck={false} />}
            </form.AppField>
            <form.AppField name="registry.username">{(field) => <field.Text label="User" description="Leave empty for a public image." autoComplete="off" />}</form.AppField>
          </div>
          <form.AppField name="registry.password">
            {(field) => <field.Text label="Password or token" description="Stored encrypted and never shown again." type="password" autoComplete="new-password" />}
          </form.AppField>
        </Fold>
        </fieldset>
        <fieldset className={styles.group} disabled={created && !varsEditable}>
          <VariablesFold value={variables} onChange={(value) => form.setFieldValue("variables", value)} canWrite={ctx.can.envWrite} open={varsEditable} />
        </fieldset>
        <fieldset className={styles.group} disabled={created}>
          <ServerFold value={server} onChange={(value) => form.setFieldValue("server_id", value)} error={errorAt(flow.state.fieldErrors, "placement/server_id")} />
        </fieldset>
        </div>
        </div>
      </div>
      <FlowFooter
        flow={flow.state}
        action={{ label: summary.label, blocked, summary: summary.summary }}
        more={ctx.more(
          { kind: portNumber ? "app" : "service", source: "image", image: image.trim(), image_updates: updates?.enabled ? "true" : null, name: name.trim(), port: port.trim(), server: server === "auto" ? null : server, registry_server: registry.server.trim(), registry_user: registry.username.trim() },
          {
            note:
              vars && registry.password
                ? "Pasted variables and the registry password don’t carry over. Add them after creating."
                : vars
                  ? "Pasted variables don’t carry over. Add them under Settings → Variables after creating."
                  : registry.password
                    ? "The registry password doesn’t carry over. Enter it again there."
                    : null,
          },
        )}
        environment={environment.name}
        resumeBlocked={resumeBlocked}
      />
    </form>
  )
}

export function VolumeStep({ ctx }: { ctx: StepContext }) {
  const { flow, environment } = ctx
  const taken = useMemo(() => ctx.resources.map((item) => item.slug), [ctx.resources])
  const [defaultValues] = useState(() => ({ name: freeName("data", taken) }))
  const form = useAppForm({ defaultValues })
  const name = useSelector(form.store, (state) => state.values.name)
  const created = Boolean(flow.state.bound)
  const { setGhost } = ctx
  useEffect(() => {
    setGhost(created ? null : { name: name.trim() || "new storage", kind: "volume", meta: "Storage", status: "Use it from an app’s settings" })
  }, [setGhost, created, name])
  useEffect(() => () => setGhost(null), [setGhost])
  const blocked = !ctx.can.create ? `You can’t add resources to ${environment.name}.` : !name.trim() ? "Give it a name." : null

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (blocked || flow.state.phase === "running" || created) return
    const finalName = name.trim()
    const done = await flow.start({
      orgId: ctx.project.org_id,
      environmentId: environment.id,
      environmentName: environment.name,
      name: finalName,
      deploy: false,
      create: () => api.post<Resource>(`/environments/${environment.id}/resources`, { kind: "volume", name: finalName, slug: null, spec: {} }),
    })
    if (done) ctx.finish(done.bound, done.outcome)
  }

  return (
    <form className={styles.form} data-add-form="" noValidate onSubmit={submit}>
      <div className={styles.formScroll} {...readOnlyScroll(created)}>
        <fieldset className={styles.formBody} disabled={created}>
        <legend className="visually-hidden">Add storage</legend>
        <StepHead name={name} onName={(value) => form.setFieldValue("name", value)} nameError={errorAt(flow.state.fieldErrors, "name") ?? errorAt(flow.state.fieldErrors, "slug")} placeholder="data">
          <EnvironmentSelect environments={ctx.environments} current={environment} onSelect={ctx.switchEnvironment} />
        </StepHead>
        <p className={styles.note}>Storage that several apps in {environment.name} can use. Nothing runs in it. Connect it to an app from the app’s settings.</p>
      </fieldset>
      </div>
      <FlowFooter flow={flow.state} action={{ label: `Create ${name.trim() || "storage"}`, blocked, summary: `Creates ${name.trim() || "it"} in ${environment.name}.` }} more={ctx.more({ kind: "volume", name: name.trim() })} environment={environment.name} />
    </form>
  )
}
