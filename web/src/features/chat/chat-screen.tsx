import { useSelector } from "@tanstack/react-form"
import { type ComponentProps, memo, useCallback, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore } from "react"
import { sendForm, useAppForm } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { EmptyState } from "@/components/ui/empty-state"
import { SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api, type ChatList, type ChatSettings, type ChatSummary, type ChatThinking, type ChatThinkingInput, type ChatThread, type Org, type SendChatMessage } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { getCached, invalidate, setCached, useApi, usePolling } from "@/lib/data"
import { formatDateTime } from "@/lib/format"
import { useIsPhone } from "@/lib/media"
import { useWorkspace } from "@/lib/workspace"
import { ActionReview } from "./action-review"
import { AssistantText, Thinking, ToolTrace } from "./message"
import { hasModel, ModelSettings, settingsKey } from "./model-settings"
import { ThinkingPicker } from "./thinking-picker"
import styles from "./chat.module.css"

const tabs = [{ label: "My chats", value: "mine" }, { label: "Other chats", value: "others" }]
// Sent by the composer when its height changes (see `Transcript`).
const DOCK_RESIZE = "chat-dock-resize"
// The reader's own controls in the transcript: pressing one leaves the newest message.
const READER_CONTROLS = "summary, figcaption, button, a, [role=radio], [role=button]"

// The thinking level belongs to the account, not to an organization, so its save is one at a time across every
// organization's chat: switching organizations mid-save must neither let a message go out before the level the picker
// shows is saved, nor start a second save that the first one's rollback would then overwrite. The save remembers the
// organization it started in and reports a failure only while that organization's chat is still open.
let thinkingSave: { org: string } | null = null
const thinkingSaveListeners = new Set<() => void>()

function setThinkingSave(next: { org: string } | null) {
  thinkingSave = next
  for (const listener of thinkingSaveListeners) listener()
}

function subscribeThinkingSave(listener: () => void) {
  thinkingSaveListeners.add(listener)
  return () => {
    thinkingSaveListeners.delete(listener)
  }
}

function useThinkingSave() {
  return useSyncExternalStore(subscribeThinkingSave, () => thinkingSave, () => null)
}

export function ChatScreen() {
  const { org, orgsLoading, orgsError } = useWorkspace()
  if (org) return <OrganizationChat key={org.id} org={org} />
  return (
    <>
      <PageHeader title="AI chat" />
      {orgsError ? (
        <LoadError error={orgsError} onRetry={() => invalidate("/orgs")} what="your organizations" />
      ) : orgsLoading ? (
        <SkeletonLines lines={3} label="Loading organizations…" />
      ) : (
        <EmptyState id="no-org" title="You’re not in an organization yet">Ask an organization admin to invite you.</EmptyState>
      )}
    </>
  )
}

function OrganizationChat({ org }: { org: Org }) {
  const path = `/orgs/${org.id}/chats`
  const list = useApi<ChatList>(path)
  const settings = useApi<ChatSettings>(settingsKey)
  const [editing, setEditing] = useState(false)
  const [tab, setTab] = useState("mine")
  const mine = tab === "mine"
  const [selected, setSelected] = useState<string | null>()
  const [other, setOther] = useState<string>()
  const savingThinking = useThinkingSave() !== null
  // Whether this organization's chat is still open (a switch remounts it under another key).
  const open = useRef(true)
  useEffect(() => {
    open.current = true
    return () => {
      open.current = false
    }
  }, [])
  const [error, setError] = useState<string>()
  const chats = list.data?.chats.filter((item) => item.mine === mine) ?? []
  // Keep the open conversation steady when new messages move a different chat to the top.
  const shared = chats.find((chat) => chat.id === other) ?? chats[0]
  if (!mine && shared && shared.id !== other) setOther(shared.id)
  const id = mine ? (selected === undefined ? chats[0]?.id : selected) : shared?.id
  const form = useAppForm({
    defaultValues: { content: "" },
    onSubmit: async ({ value }) => {
      const body: SendChatMessage = { chat_id: id, content: value.content.trim() }
      const result = await api.post<ChatThread>(path, body)
      setCached(`${path}/${result.chat.id}`, result)
      setSelected(result.chat.id)
      form.setFieldValue("content", "")
      await list.reload()
    },
  })
  const draft = useSelector(form.store, (state) => state.values.content)
  const sending = useSelector(form.store, (state) => state.isSubmitting)
  const threadPath = id ? `${path}/${id}` : null
  const thread = useApi<ChatThread>(threadPath)
  usePolling(!mine ? path : null, 15_000)
  usePolling(!mine ? threadPath : null, 15_000)
  const model = settings.data && hasModel(settings.data) ? settings.data : undefined
  const ready = mine && model && !thread.error && (!id || (!thread.loading && thread.data?.chat.mine))
  const composer = useRef<HTMLTextAreaElement>(null)
  // The sticky composer's height, so the newest message scrolls into view above it, not under it.
  const conversationRef = useRef<HTMLDivElement>(null)
  const dockRef = useCallback((dock: HTMLDivElement | null) => {
    if (!dock) return
    const observer = new ResizeObserver(() => {
      const conversation = conversationRef.current
      conversation?.style.setProperty("--dock-height", `${dock.offsetHeight}px`)
      // A taller composer (more lines, an error notice) must not cover the newest reply.
      conversation?.dispatchEvent(new Event(DOCK_RESIZE))
    })
    observer.observe(dock)
    return () => observer.disconnect()
  }, [])

  function selectChat(next: string | null) {
    if (next === id) return
    if (next) void invalidate(`${path}/${next}`)
    if (!mine) {
      setOther(next ?? undefined)
      return
    }
    if (sending) return
    setSelected(next)
    form.reset()
    setError(undefined)
    if (!next) composer.current?.focus()
  }

  // The composer's quick switch changes only the thinking level, one save at a time; the next message
  // waits for it, so it always goes out with the level the picker shows. Model settings stay closed
  // meanwhile, and a failure puts back only the level, never older copies of the other settings.
  async function saveThinking(thinking: ChatThinking) {
    const current = settings.data
    if (!current || thinkingSave) return
    setThinkingSave({ org: org.id })
    setCached(settingsKey, { ...current, thinking })
    try {
      const body: ChatThinkingInput = { thinking }
      setCached(settingsKey, await api.put<ChatSettings>(`${settingsKey}/thinking`, body))
    } catch (caught) {
      setCached(settingsKey, { ...(getCached<ChatSettings>(settingsKey) ?? current), thinking: current.thinking })
      if (open.current) notify.error("Couldn’t change the thinking level", { description: errorMessage(caught) })
    } finally {
      setThinkingSave(null)
    }
  }

  async function send() {
    if (!ready || !draft.trim() || form.state.isSubmitting || savingThinking) return
    setError(undefined)
    try {
      await sendForm(form)
    } catch (caught) {
      setError(errorMessage(caught))
    }
  }

  function conversation() {
    if (list.error) return <LoadError error={list.error} onRetry={list.reload} what="chats" />
    if (!list.data || (!mine && list.loading)) return <SkeletonLines lines={4} label="Loading chats…" />
    if (!mine && !chats.length) {
      return <EmptyState id="other-chats" title="No other chats to show">Chats you can read from other people in {org.name} appear here.</EmptyState>
    }
    return (
      <div className={styles.layout}>
        {chats.length ? <History chats={chats} id={id} select={selectChat} disabled={mine && sending} /> : null}
        <div className={styles.conversation} ref={conversationRef}>
          {thread.error ? (
            <LoadError error={thread.error} onRetry={thread.reload} what="this chat" />
          ) : id && (!thread.data || thread.loading) ? (
            <SkeletonLines lines={4} label="Loading conversation…" />
          ) : thread.data || (mine && sending) ? (
            <Transcript thread={thread.data} mine={mine} pending={mine && sending ? draft : undefined} />
          ) : null}
          {mine && settings.error ? (
            <LoadError error={settings.error} onRetry={settings.reload} what="model settings" />
          ) : mine && !settings.data ? (
            <SkeletonLines lines={2} label="Loading model settings…" />
          ) : mine && !model ? (
            <EmptyState id="configure-chat" title={settings.data?.model ? "Add an API key to chat" : "Choose a model to start chatting"} action={{ label: "Model settings", onAction: () => setEditing(true) }}>
              Connect OpenRouter or another OpenAI-compatible service to ask about your apps and servers.
            </EmptyState>
          ) : ready ? (
            <>
              {!id && !sending ? (
                <Section id="new-chat" title={`Ask about ${org.name}`}>
                  <p className={styles.detail}>Ask about apps, deploys, logs, domains, servers and backups. You review any change before it runs.</p>
                </Section>
              ) : null}
              <div className={styles.dock} ref={dockRef} data-toast-clear="">
                {error ? <Notice live tone="danger" title="Couldn’t send your message">{error}</Notice> : null}
                <form
                  className={styles.composer}
                  onSubmit={(event) => {
                    event.preventDefault()
                    void send()
                  }}
                >
                  <AutoGrowTextarea
                    ref={composer}
                    aria-label="Message"
                    aria-describedby="sharing"
                    placeholder="Ask about your apps, servers or domains…"
                    rows={1}
                    maxLength={8000}
                    readOnly={sending}
                    value={sending ? "" : draft}
                    onChange={(event) => form.setFieldValue("content", event.target.value)}
                    onKeyDown={(event) => {
                      if (event.key !== "Enter" || event.shiftKey || event.nativeEvent.isComposing) return
                      event.preventDefault()
                      event.currentTarget.form?.requestSubmit()
                    }}
                  />
                  <div className={styles.footer}>
                    <ThinkingPicker value={model.thinking ?? "off"} onChange={(level) => void saveThinking(level)} disabled={sending || savingThinking} />
                    <Button type="submit" variant="primary" data-agent-confirm="Send this message to your model" disabled={sending || savingThinking || !draft.trim()}>Send</Button>
                  </div>
                </form>
                <p id="sharing" className={styles.sharing}>Members with access can read this chat. Keep secrets out of messages.</p>
              </div>
            </>
          ) : null}
        </div>
      </div>
    )
  }

  return (
    <>
      <PageHeader
        title="AI chat"
        meta={mine && model ? <><span>{model.provider === "openrouter" ? "OpenRouter" : "OpenAI-compatible"}</span><span className="mono">{model.model}</span></> : null}
        actions={mine && model ? (
          <>
            <Button disabled={sending || savingThinking} onClick={() => setEditing(true)}>Model settings</Button>
            {id ? <Button disabled={sending} onClick={() => selectChat(null)}>New chat</Button> : null}
          </>
        ) : null}
      />
      <ResourceTabs label="Chats" tabs={tabs} value={tab} onValueChange={(next) => {
        setTab(next)
        if (next === "others") {
          if (!sending && selected === undefined) setSelected(id ?? null)
          void invalidate(path)
        }
      }}>
        {(current) => current === tab ? conversation() : null}
      </ResourceTabs>
      {editing && settings.data ? <ModelSettings settings={settings.data} close={() => setEditing(false)} /> : null}
    </>
  )
}

function History({ chats, id, select, disabled }: { chats: ChatSummary[]; id?: string | null; select: (id: string) => void; disabled: boolean }) {
  const phone = useIsPhone()
  if (phone) {
    return (
      <SelectInput
        aria-label="Chat history"
        placeholder="Chat history"
        disabled={disabled}
        value={id ?? null}
        options={chats.map((chat) => ({ value: chat.id, label: chat.mine ? chat.title : `${chat.owner_name} · ${chat.title}` }))}
        onValueChange={(next) => { if (next) select(next) }}
      />
    )
  }
  return (
    <Section id="history" title="Chat history" className={styles.history}>
      <ul>
        {chats.map((chat) => (
          <li key={chat.id}>
            <button type="button" aria-current={chat.id === id ? "true" : undefined} disabled={disabled} onClick={() => select(chat.id)}>
              <span>{chat.title}</span>
              <small>{!chat.mine ? `${chat.owner_name} · ` : ""}{formatDateTime(chat.updated_at)}</small>
            </button>
          </li>
        ))}
      </ul>
    </Section>
  )
}

// Grows with its text up to a cap (then scrolls), like ChatGPT's composer.
function AutoGrowTextarea({ ref, value, ...props }: ComponentProps<"textarea">) {
  const inner = useRef<HTMLTextAreaElement>(null)
  useLayoutEffect(() => {
    const element = inner.current
    if (!element) return
    element.style.height = "auto"
    element.style.height = `${element.scrollHeight}px`
  }, [value])
  return (
    <textarea
      {...props}
      value={value}
      ref={(element) => {
        inner.current = element
        if (typeof ref === "function") ref(element)
        else if (ref) ref.current = element
      }}
    />
  )
}

// Without streaming the wait can't be described, only acknowledged.
function PendingReply() {
  const [seconds, setSeconds] = useState(0)
  useEffect(() => {
    const started = Date.now()
    const timer = window.setInterval(() => setSeconds(Math.floor((Date.now() - started) / 1000)), 1000)
    return () => window.clearInterval(timer)
  }, [])
  const label = seconds < 20 ? "Working…" : "Still working…"
  const detail = seconds >= 20 ? "Replies that read a lot of data can take a few minutes." : undefined
  return (
    <div className={styles.assistant} aria-busy="true">
      <div className={styles.author}>
        <strong>Assistant</strong>
      </div>
      <Status live tone="progress" label={label} detail={detail} />
    </div>
  )
}

// Memoized: typing in the composer changes none of its props (the cached thread keeps its identity and
// `pending` is set only while sending), so replies are not parsed and highlighted again per keystroke.
const Transcript = memo(function Transcript({ thread, mine, pending }: { thread?: ChatThread; mine: boolean; pending?: string }) {
  const end = useRef<HTMLDivElement>(null)
  const log = useRef<HTMLDivElement>(null)
  const writable = mine && thread?.chat.mine
  // Whether the reader is at the newest message. Kept as state, set when the transcript scrolls there
  // itself and updated by the reader's own scrolling, never measured after content has already grown:
  // growth (lazy Markdown and highlighting, an opening preview) keeps them there until they scroll up
  // or open a step.
  const pinned = useRef(true)
  useEffect(() => {
    pinned.current = true
    end.current?.scrollIntoView({ block: "end" })
  }, [thread?.chat.id, thread?.messages.length, pending])
  useEffect(() => {
    const element = log.current
    if (!element) return
    let lastY = window.scrollY
    const atEnd = () => {
      const marker = end.current
      if (!marker) return false
      const margin = parseFloat(getComputedStyle(marker).scrollMarginBottom) || 0
      return marker.getBoundingClientRect().bottom <= window.innerHeight - margin + 8
    }
    const onScroll = () => {
      // Scrolling up leaves the newest message; reaching it again follows again. Scroll anchoring
      // only ever moves down, so it never unpins.
      if (window.scrollY < lastY - 2) pinned.current = false
      if (atEnd()) pinned.current = true
      lastY = window.scrollY
    }
    const unpin = (event: Event) => {
      if (event.target instanceof Element && event.target.closest(READER_CONTROLS)) pinned.current = false
    }
    const unpinAll = () => {
      pinned.current = false
    }
    const follow = () => {
      if (pinned.current) end.current?.scrollIntoView({ block: "end" })
    }
    const observer = new ResizeObserver(follow)
    observer.observe(element)
    const conversation = element.parentElement
    conversation?.addEventListener(DOCK_RESIZE, follow)
    window.addEventListener("scroll", onScroll, { passive: true })
    // Opening a step is the reader's own action: stop following before the step grows. `toggle` does
    // not bubble and may come after the growth is observed, so the press itself unpins as well.
    element.addEventListener("pointerdown", unpin, true)
    element.addEventListener("click", unpin, true)
    element.addEventListener("toggle", unpinAll, true)
    return () => {
      observer.disconnect()
      conversation?.removeEventListener(DOCK_RESIZE, follow)
      window.removeEventListener("scroll", onScroll)
      element.removeEventListener("pointerdown", unpin, true)
      element.removeEventListener("click", unpin, true)
      element.removeEventListener("toggle", unpinAll, true)
    }
  }, [thread?.chat.id])
  return (
    <>
      {thread && !writable ? <p className={styles.readOnly}>Read only · {thread.chat.owner_name}</p> : null}
      <div role="log" aria-label="Conversation" className={styles.log} ref={log}>
        {thread?.messages.map((message, index) => message.role === "user" ? (
          <div key={`${thread.chat.id}:${index}`} className={styles.user}>
            <div className={styles.author}>
              <strong>{writable ? "You" : thread.chat.owner_name}</strong>
              <time dateTime={message.created_at}>{formatDateTime(message.created_at)}</time>
            </div>
            <p className={styles.bubble}>{message.content}</p>
          </div>
        ) : (
          <div key={`${thread.chat.id}:${index}`} className={styles.assistant}>
            <div className={styles.author}>
              <strong>Assistant</strong>
              <time dateTime={message.created_at}>{formatDateTime(message.created_at)}</time>
            </div>
            {message.thinking || message.tools?.length ? (
              <div className={styles.steps}>
                {message.thinking ? <Thinking text={message.thinking} /> : null}
                <ToolTrace calls={message.tools ?? []} />
              </div>
            ) : null}
            <AssistantText content={message.content} />
            {message.action ? (
              writable && index === thread.messages.length - 1 && !pending ? (
                <ActionReview action={message.action} proposalId={`chat:${thread.chat.id}:${index}`} />
              ) : (
                <p className={styles.detail}>Proposed {message.action.operation} of {message.action.resource_name}</p>
              )
            ) : null}
          </div>
        ))}
        {pending ? (
          <>
            <div className={styles.user}>
              <div className={styles.author}>
                <strong>You</strong>
              </div>
              <p className={styles.bubble}>{pending}</p>
            </div>
            <PendingReply />
          </>
        ) : null}
        <div ref={end} className={styles.end} />
      </div>
    </>
  )
})
