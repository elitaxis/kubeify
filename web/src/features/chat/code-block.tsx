"use client"

import { Check, Copy } from "lucide-react"
import { type ReactNode, useMemo, useState } from "react"
import { buttonClass } from "@/components/ui/button-class"
import { useCopy } from "@/components/ui/copyable"
import { Segmented } from "@/components/ui/forms"
import styles from "./markdown.module.css"

const PREVIEWABLE = new Set(["html", "htm", "xhtml", "svg"])

// Injected before the model's markup. The preview also inherits the dashboard's own policy, so
// scripts never run; this one takes away the network too (no remote images, fonts or styles).
const PREVIEW_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; form-action 'none'; base-uri 'none'"

const XLINK = "http://www.w3.org/1999/xlink"

// Elements that could navigate or bring a URL back: refreshes, `<base>`, nested frames, SVG animation
// (which can set `href` after the fact) and templates (declarative shadow roots, whose content the
// sweep below would not reach).
const REMOVED =
  "meta[http-equiv], base, iframe, frame, frameset, noframes, object, embed, portal, template, set, animate, animateMotion, animateTransform, discard"

// Presentation attributes the preview keeps on `<html>` and `<body>` (a page's colors often live on
// `<body style>`); event handlers would not run anyway, and anything that names a URL goes.
const ROOT_ATTRIBUTES = ["style", "class", "id", "lang", "dir", "bgcolor", "text"]

export type NeutralizedMarkup = { head: string; body: string; htmlAttributes: string; bodyAttributes: string }

const escapeAttribute = (value: string) =>
  value.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")

// A getter taken from the prototype (see below).
function getter<T>(proto: object, name: string): (this: T) => unknown {
  const get = Object.getOwnPropertyDescriptor(proto, name)?.get
  if (!get) throw new Error(`no ${name} getter`)
  return get as (this: T) => unknown
}

// A sandboxed frame may still navigate itself, and the dashboard's policy lets frames load its own
// pages. So nothing in a preview may lead anywhere: links lose every URL (even `#fragments`, which in
// `srcdoc` resolve against the dashboard's address), form and ping targets go, other elements keep
// only in-page references (an SVG `<use href="#shape">`), and the elements above are removed. Parsed
// in an inert document, where nothing runs or loads. Every DOM method and getter comes from its
// prototype: markup can shadow them (a form control named `getAttribute` replaces
// `form.getAttribute`; `<img name="body">` replaces `document.body`).
export function neutralizedMarkup(code: string): NeutralizedMarkup {
  const E = Element.prototype
  const D = Document.prototype
  const doc = new DOMParser().parseFromString(code, "text/html")
  const all = (selector: string) => [...D.querySelectorAll.call(doc, selector)]
  for (const el of all(REMOVED)) E.remove.call(el)
  for (const el of all("*")) {
    const link = E.matches.call(el, "a, area")
    for (const name of ["href", "action", "formaction", "ping"]) {
      const value = E.getAttribute.call(el, name)
      if (value !== null && (link || name !== "href" || !value.startsWith("#"))) E.removeAttribute.call(el, name)
    }
    const xlink = E.getAttributeNS.call(el, XLINK, "href")
    if (xlink !== null && (link || !xlink.startsWith("#"))) E.removeAttributeNS.call(el, XLINK, "href")
  }
  const html = getter<Element>(E, "innerHTML")
  const root = getter<Document>(D, "documentElement").call(doc) as Element | null
  const head = getter<Document>(D, "head").call(doc) as Element | null
  // A frameset document has no body once its frames are gone.
  const body = getter<Document>(D, "body").call(doc) as Element | null
  const attributes = (el: Element | null) =>
    ROOT_ATTRIBUTES.map((name) => {
      const value = el ? E.getAttribute.call(el, name) : null
      return value === null ? "" : ` ${name}="${escapeAttribute(value)}"`
    }).join("")
  return {
    head: head ? String(html.call(head)) : "",
    body: body ? String(html.call(body)) : "",
    htmlAttributes: attributes(root),
    bodyAttributes: attributes(body),
  }
}

export function previewDocument(code: string) {
  // The first pass may normalize harmless markup (a `<pre>` drops its leading newline); after that,
  // what the frame will parse must stay the same when cleaned again. Markup whose meaning still
  // changes (mutation tricks) gets the code view instead.
  const wrap = (m: NeutralizedMarkup) =>
    `<!doctype html><html${m.htmlAttributes}><head>${m.head}</head><body${m.bodyAttributes}>${m.body}</body></html>`
  const second = neutralizedMarkup(wrap(neutralizedMarkup(code)))
  const third = neutralizedMarkup(wrap(second))
  const keys = ["head", "body", "htmlAttributes", "bodyAttributes"] as const
  if (keys.some((key) => third[key] !== second[key])) throw new Error("preview markup is not stable")
  const { head, body, htmlAttributes, bodyAttributes } = second
  return `<!doctype html><html${htmlAttributes}><head><meta http-equiv="Content-Security-Policy" content="${PREVIEW_CSP}"><meta charset="utf-8"><meta name="color-scheme" content="light dark"><style>body{margin:16px;font:14px/1.5 system-ui,sans-serif}</style>${head}</head><body${bodyAttributes}>${body}</body></html>`
}

// A fenced block: language, Copy, and for HTML and SVG a Code/Preview switch like ChatGPT's.
export function CodeBlock({ language, code, children }: { language?: string; code: string; children: ReactNode }) {
  const { copied, copy } = useCopy()
  const previewable = Boolean(language && PREVIEWABLE.has(language))
  const [view, setView] = useState<"code" | "preview">("code")
  const label = language ?? "text"
  // Built only when shown; markup it cannot clean up falls back to the code with a note.
  const preview = useMemo(() => {
    if (view !== "preview") return undefined
    try {
      return previewDocument(code)
    } catch {
      return null
    }
  }, [view, code])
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
      {view === "preview" && preview !== null ? (
        <div className={styles.preview}>
          <iframe
            title={`${label.toUpperCase()} preview`}
            sandbox=""
            referrerPolicy="no-referrer"
            loading="lazy"
            srcDoc={preview}
          />
          <p className={styles.previewNote}>Preview only: scripts, forms, links and network requests are blocked.</p>
        </div>
      ) : (
        <>
          {preview === null ? <p className={styles.previewNote}>This markup can’t be previewed. Showing the code.</p> : null}
          <pre className={styles.pre} tabIndex={0}>{children}</pre>
        </>
      )}
    </figure>
  )
}
