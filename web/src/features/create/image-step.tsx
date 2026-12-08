"use client"

import { Box, HardDrive } from "lucide-react"
import { useEffect, useMemo, useState, type FormEvent } from "react"
import { FormField, TextInput } from "@/components/ui/forms"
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
  const [image, setImage] = useState("")
  const [port, setPort] = useState("")
  const [name, setName] = useState("")
  const [nameTouched, setNameTouched] = useState(false)
  const [registry, setRegistry] = useState({ server: "", username: "", password: "" })
  const [variables, setVariables] = useState("")
  const [server, setServer] = useState("auto")
  const created = Boolean(flow.state.bound)
  const portNumber = port.trim() ? Number(port.trim()) : null
  const portInvalid = portNumber !== null && (!Number.isInteger(portNumber) || portNumber < 1 || portNumber > 65535)

  const { setGhost } = ctx
  useEffect(() => {
    setGhost(created ? null : { name: name.trim() || "new image", kind: portNumber ? "app" : "service", meta: image.trim() ? shortImage(image.trim()) : "image", status: "Not deployed yet" })
  }, [setGhost, created, name, image, portNumber])
  useEffect(() => () => setGhost(null), [setGhost])

  const summary = deploySummary(name.trim(), ctx, "pulls the image")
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
          icon={Box}
          name={name}
          onName={(value) => {
            setNameTouched(true)
            setName(value)
          }}
          nameError={errorAt(flow.state.fieldErrors, "name") ?? errorAt(flow.state.fieldErrors, "slug")}
          placeholder="imgproxy"
        >
          <EnvironmentSelect environments={ctx.environments} current={environment} onSelect={ctx.switchEnvironment} />
        </StepHead>
        <FormField label="Image" description="Any registry. Pin a digest to deploy exactly that build." error={errorAt(flow.state.fieldErrors, "source/image")}>
          <TextInput
            mono
            value={image}
            onValueChange={(value: string) => {
              setImage(value)
              if (!nameTouched) setName(nameFromImage(value) ? freeName(nameFromImage(value), taken) : "")
            }}
            placeholder="ghcr.io/imgproxy/imgproxy:v3.27.2"
            spellCheck={false}
            autoCapitalize="off"
            name="image"
            data-add-autofocus=""
          />
        </FormField>
        <div className={styles.narrow}>
          <FormField label="Port (optional)" description="The port the container listens on. Empty: no traffic, like a worker." error={portInvalid ? "A number from 1 to 65535." : errorAt(flow.state.fieldErrors, "ports/0/container_port")}>
            <TextInput mono inputMode="numeric" value={port} onValueChange={(value: string) => setPort(value)} placeholder="8080" name="port" />
          </FormField>
        </div>
        </fieldset>
        <div className={styles.folds}>
        <fieldset className={styles.group} disabled={created}>
        <Fold title="Registry sign-in" summary={registry.username.trim() ? registry.username.trim() : "Only for private images"}>
          <div className={styles.pair}>
            <FormField label="Registry" description="Empty: the image’s registry.">
              <TextInput mono value={registry.server} onValueChange={(value: string) => setRegistry({ ...registry, server: value })} placeholder="ghcr.io" spellCheck={false} />
            </FormField>
            <FormField label="User" description="Empty for a public image.">
              <TextInput value={registry.username} onValueChange={(value: string) => setRegistry({ ...registry, username: value })} autoComplete="off" />
            </FormField>
          </div>
          <FormField label="Password or token" description="Stored encrypted; never shown again.">
            <TextInput type="password" value={registry.password} onValueChange={(value: string) => setRegistry({ ...registry, password: value })} autoComplete="new-password" />
          </FormField>
        </Fold>
        </fieldset>
        <fieldset className={styles.group} disabled={created && !varsEditable}>
          <VariablesFold value={variables} onChange={setVariables} canWrite={ctx.can.envWrite} open={varsEditable} />
        </fieldset>
        <fieldset className={styles.group} disabled={created}>
          <ServerFold value={server} onChange={setServer} error={errorAt(flow.state.fieldErrors, "placement/server_id")} />
        </fieldset>
        </div>
        </div>
      </div>
      <FlowFooter
        flow={flow.state}
        action={{ label: summary.label, blocked, summary: summary.summary }}
        more={ctx.more(
          { kind: portNumber ? "app" : "service", source: "image", image: image.trim(), name: name.trim(), port: port.trim(), server: server === "auto" ? null : server, registry_server: registry.server.trim(), registry_user: registry.username.trim() },
          {
            note:
              vars && registry.password
                ? "Pasted variables and the registry password don’t carry over: add them after creating."
                : vars
                  ? "Pasted variables don’t carry over: add them in Environment after creating."
                  : registry.password
                    ? "The registry password doesn’t carry over: enter it again there."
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
  const [name, setName] = useState(() => freeName("data", taken))
  const created = Boolean(flow.state.bound)
  const { setGhost } = ctx
  useEffect(() => {
    setGhost(created ? null : { name: name.trim() || "new volume", kind: "volume", meta: "Volume", status: "Mount it from an app’s Settings" })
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
        <legend className="visually-hidden">Add a volume</legend>
        <StepHead icon={HardDrive} name={name} onName={setName} nameError={errorAt(flow.state.fieldErrors, "name") ?? errorAt(flow.state.fieldErrors, "slug")} placeholder="data">
          <EnvironmentSelect environments={ctx.environments} current={environment} onSelect={ctx.switchEnvironment} />
        </StepHead>
        <p className={styles.note}>Storage that several apps in {environment.name} can mount. Nothing runs; mount it from an app’s Settings.</p>
      </fieldset>
      </div>
      <FlowFooter flow={flow.state} action={{ label: `Create ${name.trim() || "volume"}`, icon: "create", blocked, summary: `Creates ${name.trim() || "it"} in ${environment.name}.` }} more={ctx.more({ kind: "volume", name: name.trim() })} environment={environment.name} />
    </form>
  )
}
