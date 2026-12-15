"use client"

// Loaded on demand (see message.tsx): react-markdown, GFM and a small highlight.js language set.
// Model output never reaches the DOM as HTML: raw HTML in Markdown is shown as text (no rehype-raw), links
// are limited to http(s) and mailto, and images are links, so a reply can't load remote content.
import bash from "highlight.js/lib/languages/bash"
import css from "highlight.js/lib/languages/css"
import diff from "highlight.js/lib/languages/diff"
import dockerfile from "highlight.js/lib/languages/dockerfile"
import go from "highlight.js/lib/languages/go"
import ini from "highlight.js/lib/languages/ini"
import javascript from "highlight.js/lib/languages/javascript"
import json from "highlight.js/lib/languages/json"
import nginx from "highlight.js/lib/languages/nginx"
import plaintext from "highlight.js/lib/languages/plaintext"
import python from "highlight.js/lib/languages/python"
import rust from "highlight.js/lib/languages/rust"
import shell from "highlight.js/lib/languages/shell"
import sql from "highlight.js/lib/languages/sql"
import typescript from "highlight.js/lib/languages/typescript"
import xml from "highlight.js/lib/languages/xml"
import yaml from "highlight.js/lib/languages/yaml"
import type { ReactNode } from "react"
import ReactMarkdown, { type Components } from "react-markdown"
import rehypeHighlight from "rehype-highlight"
import remarkGfm from "remark-gfm"
import { CodeBlock } from "./code-block"
import styles from "./markdown.module.css"

const languages = { bash, css, diff, dockerfile, go, ini, javascript, json, nginx, plaintext, python, rust, shell, sql, typescript, xml, yaml }
const aliases = {
  bash: ["sh", "zsh", "console"],
  ini: ["toml", "env", "dotenv", "conf"],
  javascript: ["js", "jsx", "mjs", "cjs"],
  typescript: ["ts", "tsx"],
  xml: ["html", "htm", "svg", "xhtml"],
  yaml: ["yml"],
  plaintext: ["text", "txt", "log", "plain"],
  python: ["py"],
  rust: ["rs"],
  dockerfile: ["docker", "containerfile"],
}

const SAFE_PROTOCOLS = new Set(["http:", "https:", "mailto:"])

// Only absolute http(s) and mailto links survive; anything else becomes plain text.
export function safeUrl(url: string): string {
  try {
    const parsed = new URL(url)
    return SAFE_PROTOCOLS.has(parsed.protocol) ? parsed.href : ""
  } catch {
    return ""
  }
}

interface HastNode {
  type: string
  value?: string
  tagName?: string
  properties?: { className?: unknown }
  children?: HastNode[]
}

function text(node: HastNode | undefined): string {
  if (!node) return ""
  if (node.type === "text") return node.value ?? ""
  return (node.children ?? []).map(text).join("")
}

function language(node: HastNode | undefined): string | undefined {
  const code = node?.children?.find((child) => child.tagName === "code")
  const classes = code?.properties?.className
  const list = Array.isArray(classes) ? classes : []
  const match = list.map(String).find((name) => name.startsWith("language-"))
  return match?.slice("language-".length).toLowerCase()
}

function ExternalLink({ href, children }: { href?: string; children?: ReactNode }) {
  const url = href ? safeUrl(href) : ""
  if (!url) return <span>{children}</span>
  return (
    <a href={url} target="_blank" rel="noopener noreferrer nofollow" className={styles.link}>
      {children}
    </a>
  )
}

const components: Components = {
  a: ({ href, children }) => <ExternalLink href={href}>{children}</ExternalLink>,
  // Never fetch images a model names: show where it points instead.
  img: ({ src, alt }) => {
    const url = typeof src === "string" ? safeUrl(src) : ""
    const label = alt ? `Image: ${alt}` : "Image"
    return url ? (
      <ExternalLink href={url}>
        {label} <span className={styles.imageUrl}>({url})</span>
      </ExternalLink>
    ) : (
      <span>{label}</span>
    )
  },
  pre: ({ node, children }) => (
    <CodeBlock language={language(node as HastNode | undefined)} code={text(node as HastNode | undefined).replace(/\n$/, "")}>
      {children}
    </CodeBlock>
  ),
  table: ({ children }) => (
    <div className={styles.tableScroll} tabIndex={0} role="region" aria-label="Table">
      <table>{children}</table>
    </div>
  ),
  input: ({ type, checked }) =>
    type === "checkbox" ? <input type="checkbox" checked={Boolean(checked)} disabled aria-label={checked ? "Done" : "Not done"} readOnly /> : null,
}

export default function Markdown({ children }: { children: string }) {
  return (
    <div className={styles.markdown}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        rehypePlugins={[[rehypeHighlight, { languages, aliases, detect: false, plainText: ["plaintext"] }]]}
        components={components}
        urlTransform={(url) => safeUrl(url)}
      >
        {children}
      </ReactMarkdown>
    </div>
  )
}
