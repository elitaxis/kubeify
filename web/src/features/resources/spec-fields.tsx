import { Plus, X } from "lucide-react"
import { useState, type ComponentProps, type CSSProperties, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { ApiError } from "@/lib/api"
import { CheckboxField, FormField, NumberField, Segmented, SelectInput, TextInput, CodeEditor } from "@/components/ui/forms"
import type { FileMount, HealthCheck, Hook, PortConfig, RestartPolicy, VolumeMount } from "@/lib/api/types"
import { joinCommand, splitCommand } from "./model"
import styles from "./resources.module.css"

export type FieldErrors = Record<string, string>

// Field errors arrive as JSON-pointer-like paths (`spec/ports/0/container_port`); look one up by its tail.
export function errorAt(errors: FieldErrors, path: string): string | undefined {
  return errors[path] ?? errors[`spec/${path}`] ?? Object.entries(errors).find(([key]) => key.endsWith(`/${path}`))?.[1]
}

const cols = (count: number) => ({ "--cols": count }) as CSSProperties

function num(value: number | null): number | undefined {
  return value === null || Number.isNaN(value) ? undefined : value
}

// `publishBlocked`: why no port can be opened to the internet here. One that is open already can still be closed.
export function PortsEditor({
  value,
  onChange,
  errors = {},
  allocated = [],
  publishBlocked,
}: {
  value: PortConfig[]
  onChange: (next: PortConfig[]) => void
  errors?: FieldErrors
  allocated?: { container_port: number; host_port: number }[]
  publishBlocked?: ReactNode
}) {
  // Ports go back exactly as read until edited; an edited port is the person's own, so Kubeify's `defaulted` mark goes.
  const update = (index: number, patch: Partial<PortConfig>) =>
    onChange(
      value.map((port, at) => {
        if (at !== index) return port
        const next = { ...port, ...patch }
        delete next.defaulted
        return next
      }),
    )
  return (
    <div className={styles.listEditor}>
      {value.map((port, index) => {
        const assigned = allocated.find((item) => item.container_port === port.container_port)
        return (
          <div key={index} className={styles.listRow} style={cols(3)}>
            <FormField label="Port in the app" error={errorAt(errors, `ports/${index}/container_port`)}>
              <NumberField value={port.container_port || null} onValueChange={(next: number | null) => update(index, { container_port: num(next) ?? 0 })} min={1} max={65535} format={{ useGrouping: false }} />
            </FormField>
            <FormField label="Protocol">
              <SelectInput
                options={[
                  { value: "tcp", label: "TCP" },
                  { value: "udp", label: "UDP" },
                ]}
                value={port.protocol ?? "tcp"}
                onValueChange={(next) => update(index, { protocol: next ?? "tcp" })}
              />
            </FormField>
            <FormField
              label="Port on the server"
              description={port.publish ? (assigned ? `Using ${assigned.host_port}` : "Leave empty to pick one automatically") : "Not open to the internet"}
              error={errorAt(errors, `ports/${index}/publish/host_port`)}
            >
              <NumberField
                value={port.publish?.host_port ?? null}
                onValueChange={(next: number | null) => update(index, { publish: port.publish ? { host_port: num(next) ?? null } : port.publish })}
                min={1}
                max={65535}
                format={{ useGrouping: false }}
                disabled={!port.publish}
              />
            </FormField>
            <Button variant="ghost" size="sm" iconOnly aria-label={`Remove port ${port.container_port || index + 1}`} onClick={() => onChange(value.filter((_, at) => at !== index))}>
              <X aria-hidden="true" />
            </Button>
            <div className={styles.fullRow}>
              <CheckboxField
                label="Open to the internet"
                description={publishBlocked && !port.publish ? publishBlocked : "Anyone can connect on the server’s address. Turning this on or off, or changing the port, briefly interrupts websites on that server."}
                checked={Boolean(port.publish)}
                disabled={Boolean(publishBlocked) && !port.publish}
                onCheckedChange={(checked) => update(index, { publish: checked ? { host_port: null } : null })}
              />
            </div>
          </div>
        )
      })}
      <div>
        <Button size="sm" onClick={() => onChange([...value, { container_port: 0, protocol: "tcp", publish: null }])}>
          <Plus aria-hidden="true" />
          Add port
        </Button>
      </div>
    </div>
  )
}

type ProbeKind = "none" | "http" | "tcp" | "command"

export function HealthEditor({ value, onChange, errors = {}, defaultPort }: { value: HealthCheck | null; onChange: (next: HealthCheck | null) => void; errors?: FieldErrors; defaultPort?: number }) {
  const kind: ProbeKind = value ? value.probe.type : "none"
  const probe = value?.probe
  const setKind = (next: ProbeKind) => {
    if (next === "none") return onChange(null)
    const base = { interval_seconds: value?.interval_seconds ?? 5, timeout_seconds: value?.timeout_seconds ?? 3, retries: value?.retries ?? 3, start_period_seconds: value?.start_period_seconds ?? 0 }
    const port = probe && "port" in probe ? probe.port : (defaultPort ?? 80)
    onChange({
      ...base,
      probe: next === "http" ? { type: "http", port, path: probe?.type === "http" ? probe.path : "/" } : next === "tcp" ? { type: "tcp", port } : { type: "command", command: probe?.type === "command" ? probe.command : [] },
    })
  }
  const timing = (patch: Partial<HealthCheck>) => value && onChange({ ...value, ...patch })
  return (
    <div className={styles.form}>
      <FormField label="How to check">
        <Segmented
          aria-label="Health check type"
          value={kind}
          onValueChange={(next) => setKind(next as ProbeKind)}
          options={[
            { value: "none", label: "None" },
            { value: "http", label: "HTTP request" },
            { value: "tcp", label: "TCP connection" },
            { value: "command", label: "Command" },
          ]}
        />
      </FormField>
      {probe?.type === "http" || probe?.type === "tcp" ? (
        <div className={styles.formRow}>
          <FormField label="Port" error={errorAt(errors, "health_check/probe/port")}>
            <NumberField value={probe.port} onValueChange={(next: number | null) => value && onChange({ ...value, probe: { ...probe, port: num(next) ?? 0 } })} min={1} max={65535} format={{ useGrouping: false }} />
          </FormField>
          {probe.type === "http" ? (
            <FormField label="Path" error={errorAt(errors, "health_check/probe/path")}>
              <TextInput mono value={probe.path ?? "/"} onValueChange={(next: string) => value && onChange({ ...value, probe: { ...probe, path: next } })} spellCheck={false} />
            </FormField>
          ) : null}
        </div>
      ) : null}
      {probe?.type === "command" ? (
        <FormField label="Command" description="Runs inside the app. It is healthy when the command finishes without an error." error={errorAt(errors, "health_check/probe/command")}>
          <CommandInput command={probe.command} onCommand={(command) => value && onChange({ ...value, probe: { type: "command", command } })} placeholder="pg_isready -U app" />
        </FormField>
      ) : null}
      {value ? (
        <div className={styles.formPair}>
          <FormField label="Check every">
            <NumberField unit="seconds" value={value.interval_seconds ?? 5} onValueChange={(next: number | null) => timing({ interval_seconds: num(next) })} min={1} max={300} />
          </FormField>
          <FormField label="Give up after">
            <NumberField unit="seconds" value={value.timeout_seconds ?? 3} onValueChange={(next: number | null) => timing({ timeout_seconds: num(next) })} min={1} max={60} />
          </FormField>
          <FormField label="Failures before unhealthy">
            <NumberField unit="checks" value={value.retries ?? 3} onValueChange={(next: number | null) => timing({ retries: num(next) })} min={1} max={20} />
          </FormField>
          <FormField label="Startup grace period" description="Failed checks don’t count during this time.">
            <NumberField unit="seconds" value={value.start_period_seconds ?? 0} onValueChange={(next: number | null) => timing({ start_period_seconds: num(next) })} min={0} max={600} />
          </FormField>
        </div>
      ) : (
        <p className={styles.note}>Without a check, a copy counts as healthy once it accepts connections on its port (it waits up to a minute).</p>
      )}
    </div>
  )
}

export interface RuntimeLimits {
  replicas: number
  cpu_millicores: number | null
  memory_mb: number | null
  restart: RestartPolicy
}

export function LimitsEditor({ value, onChange, errors = {}, showReplicas = true, showRestart = true }: { value: RuntimeLimits; onChange: (next: RuntimeLimits) => void; errors?: FieldErrors; showReplicas?: boolean; showRestart?: boolean }) {
  return (
    <div className={styles.formPair}>
      {showReplicas ? (
        <FormField label="Copies" description="All run on one server." error={errorAt(errors, "replicas")}>
          <NumberField value={value.replicas} onValueChange={(next: number | null) => onChange({ ...value, replicas: num(next) ?? 1 })} min={0} max={50} />
        </FormField>
      ) : null}
      <FormField label="CPU" description="Per copy. Leave empty for no limit." error={errorAt(errors, "limits/cpu_millicores")}>
        <NumberField
          unit="cores"
          value={value.cpu_millicores === null ? null : value.cpu_millicores / 1000}
          onValueChange={(next: number | null) => onChange({ ...value, cpu_millicores: next === null ? null : Math.round(next * 1000) })}
          min={0.05}
          step={0.001}
          buttonStep={0.25}
          format={{ useGrouping: false, maximumFractionDigits: 3 }}
        />
      </FormField>
      <FormField label="Memory" description="Per copy. Leave empty for no limit." error={errorAt(errors, "limits/memory_mb")}>
        <NumberField unit="MB" value={value.memory_mb} onValueChange={(next: number | null) => onChange({ ...value, memory_mb: num(next) ?? null })} min={16} step={1} buttonStep={64} format={{ useGrouping: false }} />
      </FormField>
      {showRestart ? (
      <FormField label="Restart">
        <SelectInput
          options={[
            { value: "unless_stopped", label: "Unless stopped" },
            { value: "always", label: "Always" },
            { value: "on_failure", label: "After a failure" },
            { value: "no", label: "Never" },
          ]}
          value={value.restart}
          onValueChange={(next) => onChange({ ...value, restart: (next ?? "unless_stopped") as RestartPolicy })}
        />
      </FormField>
      ) : null}
    </div>
  )
}

export function VolumesEditor({ value, onChange, errors = {} }: { value: VolumeMount[]; onChange: (next: VolumeMount[]) => void; errors?: FieldErrors }) {
  const update = (index: number, patch: Partial<VolumeMount>) => onChange(value.map((item, at) => (at === index ? { ...item, ...patch } : item)))
  return (
    <div className={styles.listEditor}>
      {value.map((volume, index) => (
        <div key={index} className={styles.listRow} style={cols(2)}>
          <FormField label="Storage name" error={errorAt(errors, `volumes/${index}/name`)} description={volume.shared ? "The short name of a storage resource in this environment" : undefined}>
            <TextInput mono value={volume.name} onValueChange={(next: string) => update(index, { name: next })} spellCheck={false} autoCapitalize="off" placeholder="data" />
          </FormField>
          <FormField label="Folder in the app" error={errorAt(errors, `volumes/${index}/path`)}>
            <TextInput mono value={volume.path} onValueChange={(next: string) => update(index, { path: next })} spellCheck={false} placeholder="/var/lib/app" />
          </FormField>
          <Button variant="ghost" size="sm" iconOnly aria-label={`Remove storage ${volume.name || index + 1}`} onClick={() => onChange(value.filter((_, at) => at !== index))}>
            <X aria-hidden="true" />
          </Button>
          <div className={`${styles.inline} ${styles.fullRow}`}>
            <CheckboxField label="Read-only" checked={Boolean(volume.read_only)} onCheckedChange={(checked) => update(index, { read_only: checked })} />
            <CheckboxField label="Use a storage resource" checked={Boolean(volume.shared)} onCheckedChange={(checked) => update(index, { shared: checked })} />
          </div>
        </div>
      ))}
      <div>
        <Button size="sm" onClick={() => onChange([...value, { name: "", path: "", read_only: false, shared: false }])}>
          <Plus aria-hidden="true" />
          Add storage
        </Button>
      </div>
    </div>
  )
}

export interface FileDraft extends FileMount {
  content: string
  // Secret files that already exist keep their stored content unless a new one is typed.
  stored?: boolean
  // Stored as a secret: unticking `secret` needs new contents (the stored ones are never unsealed).
  storedSecret?: boolean
}

// Files that were stored as secrets and are now unticked with no new contents.
export function unsealedWithoutContent(files: FileDraft[]): FieldErrors {
  const out: FieldErrors = {}
  files.forEach((file, index) => {
    if (file.storedSecret && !file.secret && file.content === "") out[`files/${index}/content`] = "Enter the new contents: a file that stops being secret doesn’t keep its old contents."
  })
  return out
}

export function FilesEditor({ value, onChange, errors = {} }: { value: FileDraft[]; onChange: (next: FileDraft[]) => void; errors?: FieldErrors }) {
  const update = (index: number, patch: Partial<FileDraft>) => onChange(value.map((item, at) => (at === index ? { ...item, ...patch } : item)))
  return (
    <div className={styles.listEditor}>
      {value.map((file, index) => (
        <div key={index} className={styles.listRow} style={cols(1)}>
          <div className={styles.form}>
            <FormField label="File path in the app" error={errorAt(errors, `files/${index}/path`)}>
              <TextInput mono value={file.path} onValueChange={(next: string) => update(index, { path: next })} spellCheck={false} placeholder="/etc/app/config.toml" />
            </FormField>
            <CheckboxField label="Secret" description="Stored encrypted. Only people allowed to reveal secrets can read it back." checked={Boolean(file.secret)} onCheckedChange={(checked) => update(index, { secret: checked })} />
            <FormField label="Contents" description={file.secret && file.stored ? "Leave empty to keep the stored contents." : file.storedSecret ? "Required: a file that stops being secret doesn’t keep its old contents." : undefined} error={errorAt(errors, `files/${index}/content`) ?? errorAt(errors, `files/${index}/secret`)}>
              <CodeEditor rows={10} value={file.content} onChange={(event) => update(index, { content: event.target.value })} spellCheck={false} name={`file-${index}`} />
            </FormField>
          </div>
          <Button variant="ghost" size="sm" iconOnly aria-label={`Remove file ${file.path || index + 1}`} onClick={() => onChange(value.filter((_, at) => at !== index))}>
            <X aria-hidden="true" />
          </Button>
        </div>
      ))}
      <div>
        <Button size="sm" onClick={() => onChange([...value, { path: "", secret: false, content: "" }])}>
          <Plus aria-hidden="true" />
          Add file
        </Button>
      </div>
    </div>
  )
}

const sameWords = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((word, at) => word === b[at])

// A command as it is typed. What's stored is its words, so the text itself is kept here: written back from the words
// after every key, a space at the end would vanish before the next word.
function CommandInput({ command, onCommand, ...props }: { command: readonly string[] | null | undefined; onCommand: (command: string[]) => void } & Omit<ComponentProps<typeof TextInput>, "value" | "defaultValue" | "onValueChange" | "mono">) {
  const [text, setText] = useState(() => joinCommand(command))
  // Changed from outside (Discard).
  if (!sameWords(splitCommand(text), command ?? [])) setText(joinCommand(command))
  return (
    <TextInput
      mono
      spellCheck={false}
      value={text}
      onValueChange={(next: string) => {
        setText(next)
        onCommand(splitCommand(next))
      }}
      {...props}
    />
  )
}

export function HookEditor({ label, description, placeholder = 'sh -c "./migrate up"', value, onChange, errors = {}, path }: { label: string; description: string; placeholder?: string; value: Hook | null; onChange: (next: Hook | null) => void; errors?: FieldErrors; path: string }) {
  return (
    <div className={styles.hookRow}>
      <FormField label={label} description={description} error={errorAt(errors, `${path}/command`)}>
        <CommandInput command={value?.command} onCommand={(command) => onChange(command.length ? { command, timeout_seconds: value?.timeout_seconds ?? 300 } : null)} placeholder={placeholder} />
      </FormField>
      {value ? (
        <FormField label="Time limit">
          <NumberField unit="seconds" value={value.timeout_seconds ?? 300} onValueChange={(next: number | null) => onChange({ ...value, timeout_seconds: num(next) ?? 300 })} min={1} max={3600} />
        </FormField>
      ) : null}
    </div>
  )
}

// Every field error keyed by its full path (spec/ports/0/container_port), for errorAt().
export function pathErrors(error: unknown): FieldErrors {
  const out: FieldErrors = {}
  if (!(error instanceof ApiError)) return out
  for (const item of error.fieldErrors) out[item.field.replace(/^\//, "")] ??= item.message.charAt(0).toUpperCase() + item.message.slice(1)
  return out
}
