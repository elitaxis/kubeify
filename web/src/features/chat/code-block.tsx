"use client"

import { Check, Copy } from "lucide-react"
import { type ReactNode, useState } from "react"
import { buttonClass } from "@/components/ui/button-class"
import { useCopy } from "@/components/ui/copyable"
import { Segmented } from "@/components/ui/forms"
import styles from "./markdown.module.css"

const PREVIEWABLE = new Set(["html", "htm", "xhtml", "svg"])

// Injected before the model's markup. The preview also inherits the dashboard's own policy, so
// scripts never run; this one takes away the network too (no remote images, fonts or styles).
const PREVIEW_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; form-action 'none'; base-uri 'none'"

export function previewDocument(code: string) {
  return `<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="${PREVIEW_CSP}"><meta charset="utf-8"><meta name="color-scheme" content="light dark"><style>body{margin:16px;font:14px/1.5 system-ui,sans-serif}</style></head><body>${code}</body></html>`
}

// A fenced block: language, Copy, and for HTML and SVG a Code/Preview switch like ChatGPT's.
export function CodeBlock({ language, code, children }: { language?: string; code: string; children: ReactNode }) {
  const { copied, copy } = useCopy()
  const previewable = Boolean(language && PREVIEWABLE.has(language))
  const [view, setView] = useState<"code" | "preview">("code")
  const label = language ?? "text"
  return (
    <figure className={styles.code} data-language={label}>
      <figcaption className={styles.codeBar}>
        <span className={styles.codeLanguage} translate="no">{label}</span>
        <span className={styles.codeActions}>
          {previewable ? (
            <Segmented
              aria-label={`Show ${label} as`}
              value={view}
              onValueChange={(value) => setView(value === "preview" ? "preview" : "code")}
              options={[{ value: "code", label: "Code" }, { value: "preview", label: "Preview" }]}
            />
          ) : null}
          <button
            type="button"
            className={buttonClass({ variant: "ghost", size: "sm" })}
            onClick={() => void copy(code)}
            aria-label={copied ? "Copied" : `Copy ${label} code`}
          >
            {copied ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
            {copied ? "Copied" : "Copy"}
          </button>
          <span className="visually-hidden" aria-live="polite">{copied ? "Code copied" : ""}</span>
        </span>
      </figcaption>
      {view === "preview" ? (
        <div className={styles.preview}>
          <iframe
            title={`${label.toUpperCase()} preview`}
            sandbox=""
            referrerPolicy="no-referrer"
            loading="lazy"
            srcDoc={previewDocument(code)}
          />
          <p className={styles.previewNote}>Preview only: scripts, forms, links and network requests are blocked.</p>
        </div>
      ) : (
        <pre className={styles.pre} tabIndex={0}>{children}</pre>
      )}
    </figure>
  )
}
