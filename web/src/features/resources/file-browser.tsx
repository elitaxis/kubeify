"use client"

import { Download, FolderPlus, Upload } from "lucide-react"
import { useEffect, useRef, useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { FormField, SelectInput, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api, apiUrl, ApiError } from "@/lib/api"
import { withApiHeaders } from "@/lib/api/client"
import { errorMessage } from "@/lib/api/messages"
import type { FileEntry, FileListing, VolumeList } from "@/lib/api/types"
import { apiKey, invalidate, useApi } from "@/lib/data"
import { formatDateTime } from "@/lib/format"
import { formatBytes } from "./model"
import { useResource } from "./resource-screen"
import styles from "./resources.module.css"

const MAX_UPLOAD = 1024 * 1024

function join(dir: string, name: string): string {
  return `${dir.replace(/\/$/, "")}/${name}`
}

function mode(bits: number): string {
  return (bits & 0o777).toString(8).padStart(3, "0")
}

// A volume's files: listing on the left, a text preview on the right. Writable only with volume:write.
export function FileBrowser() {
  const { resource } = useResource()
  const volumes = useApi<VolumeList>(`/resources/${resource.id}/volumes`)
  const [volume, setVolume] = useState<string | null>(null)
  const items = volumes.data?.items ?? []
  const current = volume ?? items[0]?.name ?? null

  return (
    <Section id="files-browser" title="Volume files" description={volumes.data ? (volumes.data.writable ? "Read and write" : "Read-only") : undefined}>
      {volumes.error ? (
        <LoadError error={volumes.error} onRetry={() => volumes.reload()} what="volumes" />
      ) : !volumes.data ? null : items.length === 0 ? (
        <p className={styles.muted}>No volumes to browse. Add one under Volumes.</p>
      ) : (
        <div className={styles.panel}>
          {items.length > 1 ? (
            <div className={styles.filterSelect}>
              <FormField label="Volume">
                <SelectInput options={items.map((item) => ({ value: item.name, label: item.mount_path ? `${item.name} (${item.mount_path})` : item.name }))} value={current} onValueChange={setVolume} />
              </FormField>
            </div>
          ) : null}
          {current ? <Browser key={current} volume={current} writable={volumes.data.writable} /> : null}
        </div>
      )}
    </Section>
  )
}

function Browser({ volume, writable }: { volume: string; writable: boolean }) {
  const { resource } = useResource()
  const base = `/resources/${resource.id}/volumes/${encodeURIComponent(volume)}`
  const [path, setPath] = useState("/")
  const [selected, setSelected] = useState<FileEntry | null>(null)
  const [dialog, setDialog] = useState<"folder" | "delete" | null>(null)
  const [folder, setFolder] = useState("")
  const upload = useRef<HTMLInputElement>(null)
  const listingKey = apiKey(`${base}/files`, { path })
  const listing = useApi<FileListing>(listingKey)
  const parts = path.split("/").filter(Boolean)

  const open = (entry: FileEntry) => {
    if (entry.kind === "dir") {
      setPath(join(path, entry.name))
      setSelected(null)
    } else if (entry.kind === "file") {
      setSelected(entry)
    }
  }

  const refresh = () => invalidate(listingKey)

  return (
    <div className={styles.browser}>
      <div>
        <ol className={styles.crumbs} aria-label="Path">
          <li>
            <button type="button" className={styles.crumbButton} onClick={() => {
                setPath("/")
                setSelected(null)
              }}>
              {volume}
            </button>
          </li>
          {parts.map((part, index) => (
            <li key={`${index}-${part}`}>
              <button
                type="button"
                className={styles.crumbButton}
                aria-current={index === parts.length - 1 ? "location" : undefined}
                onClick={() => {
                  setPath(`/${parts.slice(0, index + 1).join("/")}`)
                  setSelected(null)
                }}
              >
                {part}
              </button>
            </li>
          ))}
        </ol>
        {writable ? (
          <div className={styles.formActions}>
            <Button size="sm" onClick={() => upload.current?.click()}>
              <Upload aria-hidden="true" />
              Upload
            </Button>
            <Button size="sm" onClick={() => {
                setFolder("")
                setDialog("folder")
              }}>
              <FolderPlus aria-hidden="true" />
              New folder
            </Button>
            <input
              ref={upload}
              type="file"
              hidden
              aria-label="Choose a file to upload"
              onChange={async (event) => {
                const file = event.target.files?.[0]
                event.target.value = ""
                if (!file) return
                if (file.size > MAX_UPLOAD) {
                  notify.error("That file is too big", { description: "Uploads are limited to 1 MB." })
                  return
                }
                try {
                  const response = await fetch(apiUrl(`${base}/files/content`, { path: join(path, file.name) }), {
                    method: "PUT",
                    credentials: "same-origin",
                    headers: withApiHeaders("PUT", { "Content-Type": "application/octet-stream" }, false),
                    body: file,
                  })
                  if (!response.ok) throw new Error((await response.json().catch(() => null))?.detail ?? response.statusText)
                  notify.success(`Uploaded ${file.name}`)
                  await refresh()
                } catch (caught) {
                  notify.error("Couldn’t upload", { description: errorMessage(caught) })
                }
              }}
            />
          </div>
        ) : null}
        <div className={styles.after}>
          {listing.error ? (
            <LoadError error={listing.error} onRetry={() => listing.reload()} what="this folder" />
          ) : (
            <DataTable<FileEntry>
              label={`Files in ${path}`}
              dense
              rows={listing.data?.entries ?? []}
              rowKey={(row) => row.name}
              loading={listing.loading && !listing.data}
              empty={listing.data?.kind === "missing" ? "This folder doesn’t exist." : "Empty folder."}
              onRowSelect={open}
              footer={listing.data?.truncated ? <span>Showing the first 1,000 entries.</span> : undefined}
              columns={[
                {
                  key: "name",
                  header: "Name",
                  cell: (row) => (row.kind === "dir" ? `${row.name}/` : row.kind === "symlink" ? `${row.name} → ${row.target}` : row.name),
                  mono: true,
                  sortValue: (row) => `${row.kind === "dir" ? 0 : 1}${row.name}`,
                },
                { key: "size", header: "Size", cell: (row) => (row.kind === "file" ? formatBytes(row.size) : "—"), align: "end", muted: true },
                { key: "modified", header: "Modified", cell: (row) => formatDateTime(row.modified_at), muted: true, hideOnNarrow: true },
                { key: "mode", header: "Mode", cell: (row) => mode(row.mode), mono: true, muted: true, hideOnNarrow: true },
              ]}
            />
          )}
        </div>
      </div>
      <div>
        {selected ? (
          <Preview
            key={join(path, selected.name)}
            base={base}
            path={join(path, selected.name)}
            entry={selected}
            writable={writable}
            onDelete={() => setDialog("delete")}
          />
        ) : (
          <p className={styles.muted}>Pick a file to preview it.</p>
        )}
      </div>
      <TaskDialog
        open={dialog === "folder"}
        onOpenChange={(next) => setDialog(next ? "folder" : null)}
        title="New folder"
        description={`Inside ${path}`}
        submitLabel="Create folder"
        submitDisabled={!folder.trim() || folder.includes("/") || folder.trim() === ".."}
        onSubmit={async () => {
          await api.post(`${base}/directories`, undefined, { query: { path: join(path, folder.trim()) } })
          notify.success(`Created ${folder.trim()}`)
          await refresh()
        }}
      >
        <FormField label="Name">
          <TextInput mono value={folder} onValueChange={(value: string) => setFolder(value)} autoFocus spellCheck={false} />
        </FormField>
      </TaskDialog>
      {dialog === "delete" && selected ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(next) => (next ? undefined : setDialog(null))}
          resourceName={selected.name}
          resourceKind="file"
          actionLabel="Delete file"
          consequences={[`${join(path, selected.name)} is deleted from the volume ${volume}.`, "Running containers see it disappear immediately."]}
          onConfirm={async () => {
            await api.delete(`${base}/files`, undefined, { query: { path: join(path, selected.name) } })
            notify.success(`Deleted ${selected.name}`)
            setSelected(null)
            setDialog(null)
            await refresh()
          }}
        />
      ) : null}
    </div>
  )
}

function Preview({ base, path, entry, writable, onDelete }: { base: string; path: string; entry: FileEntry; writable: boolean; onDelete: () => void }) {
  const [text, setText] = useState<string | null>(null)
  const [truncated, setTruncated] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    void (async () => {
      try {
        const response = await fetch(apiUrl(`${base}/files/content`, { path }), { credentials: "same-origin" })
        if (!response.ok) throw new ApiError({ type: "about:blank", title: response.statusText, status: response.status, ...(await response.json().catch(() => ({}))) })
        const buffer = new Uint8Array(await response.arrayBuffer())
        if (cancelled) return
        setTruncated(response.headers.get("x-kubeify-truncated") === "true")
        setText(buffer.subarray(0, 8000).includes(0) ? null : new TextDecoder().decode(buffer))
        if (buffer.subarray(0, 8000).includes(0)) setError("A binary file. Download it to open it.")
      } catch (caught) {
        if (!cancelled) setError(errorMessage(caught))
      }
    })()
    return () => {
      cancelled = true
    }
  }, [base, path])

  return (
    <div className={styles.form}>
      <div className={styles.formActions}>
        <span className="mono">{entry.name}</span>
        <span className={styles.faint}>{formatBytes(entry.size)}</span>
        <a className="link" href={apiUrl(`${base}/files/content`, { path, download: true })} download={entry.name}>
          <span className={styles.inline}>
            <Download aria-hidden="true" width={14} height={14} />
            Download
          </span>
        </a>
        {writable ? (
          <Button size="sm" variant="danger-secondary" onClick={onDelete}>
            Delete
          </Button>
        ) : null}
      </div>
      {error ? <Notice tone="idle" title={error} /> : text === null ? <p className={styles.muted}>Loading…</p> : <pre className={styles.preview} tabIndex={0} aria-label={`Contents of ${entry.name}`}>{text}</pre>}
      {truncated ? <p className={styles.note}>Showing the first 1 MB. Download it for the rest.</p> : null}
    </div>
  )
}
