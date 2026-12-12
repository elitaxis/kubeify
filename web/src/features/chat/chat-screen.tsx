"use client"

import { ArrowUp, Lock, Plus, Settings2 } from "lucide-react"
import { useEffect, useRef, useState } from "react"
import { Button } from "@/components/ui/button"
import { EmptyState } from "@/components/ui/empty-state"
import { SelectInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { LoadError } from "@/features/shared/load-error"
import { api, type ChatList, type ChatSummary, type ChatThread, type ChatSettings, type Org, type SendChatMessage } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { invalidate, setCached, useApi, usePolling } from "@/lib/data"
import { formatDateTime } from "@/lib/format"
import { useIsPhone } from "@/lib/media"
import { useWorkspace } from "@/lib/workspace"
import { ActionReview } from "./action-review"
import { hasModel, ModelSettings, settingsKey } from "./model-settings"
import styles from "./chat.module.css"

const tabs = [{ label: "My chats", value: "mine" }, { label: "Other chats", value: "others" }]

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
        <EmptyState id="no-org" title="You’re not in an organization yet">Ask an admin to invite you to an organization.</EmptyState>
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
  const [draft, setDraft] = useState("")
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<string>()
  const chats = list.data?.chats.filter((item) => item.mine === mine) ?? []
  // Keep the open conversation steady when new messages move a different chat to the top.
  const shared = chats.find((chat) => chat.id === other) ?? chats[0]
  if (!mine && shared && shared.id !== other) setOther(shared.id)
  const id = mine ? (selected === undefined ? chats[0]?.id : selected) : shared?.id
  const threadPath = id ? `${path}/${id}` : null
  const thread = useApi<ChatThread>(threadPath)
  usePolling(!mine ? path : null, 15_000)
  usePolling(!mine ? threadPath : null, 15_000)
  const model = settings.data && hasModel(settings.data) ? settings.data : undefined
  const ready = mine && model && !thread.error && (!id || (!thread.loading && thread.data?.chat.mine))
  const composer = useRef<HTMLTextAreaElement>(null)

  function selectChat(next: string | null) {
    if (next === id) return
    if (next) void invalidate(`${path}/${next}`)
    if (!mine) {
      setOther(next ?? undefined)
      return
    }
    if (sending) return
    setSelected(next)
    setDraft("")
    setError(undefined)
    if (!next) composer.current?.focus()
  }

  async function send() {
    if (!ready || !draft.trim() || sending) return
    setSending(true)
    setError(undefined)
    try {
      const body: SendChatMessage = { chat_id: id, content: draft.trim() }
      const result = await api.post<ChatThread>(path, body)
      setCached(`${path}/${result.chat.id}`, result)
      setSelected(result.chat.id)
      setDraft("")
      await list.reload()
    } catch (caught) {
      setError(errorMessage(caught))
    } finally {
      setSending(false)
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
        <div className={styles.conversation}>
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
              Connect OpenRouter or an OpenAI-compatible endpoint to ask about your resources and servers.
            </EmptyState>
          ) : ready ? (
            <>
              {!id && !sending ? (
                <Section id="new-chat" title={`Ask about ${org.name}`}>
                  <p className={styles.detail}>Check resource health or server updates. You’ll review any proposed change before it runs.</p>
                </Section>
              ) : null}
              {error ? <Notice live tone="danger" title="Couldn’t send your message">{error}</Notice> : null}
              <form
                className={styles.composer}
                onSubmit={(event) => {
                  event.preventDefault()
                  void send()
                }}
              >
                <textarea
                  ref={composer}
                  aria-label="Message"
                  aria-describedby="sharing"
                  placeholder="Ask about a resource or server…"
                  rows={3}
                  maxLength={8000}
                  readOnly={sending}
                  value={sending ? "" : draft}
                  onChange={(event) => setDraft(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key !== "Enter" || event.shiftKey || event.nativeEvent.isComposing) return
                    event.preventDefault()
                    event.currentTarget.form?.requestSubmit()
                  }}
                />
                <div className={styles.footer}>
                  <p id="sharing">Members with access can read this chat. Keep secrets out of messages.</p>
                  <Button type="submit" variant="primary" data-agent-confirm="Send this message to your model" disabled={sending || !draft.trim()}><ArrowUp aria-hidden="true" />Send</Button>
                </div>
              </form>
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
            <Button disabled={sending} onClick={() => setEditing(true)}><Settings2 aria-hidden="true" />Model settings</Button>
            {id ? <Button disabled={sending} onClick={() => selectChat(null)}><Plus aria-hidden="true" />New chat</Button> : null}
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

function Transcript({ thread, mine, pending }: { thread?: ChatThread; mine: boolean; pending?: string }) {
  const log = useRef<HTMLDivElement>(null)
  const writable = mine && thread?.chat.mine
  useEffect(() => {
    if (log.current) log.current.scrollTop = log.current.scrollHeight
  }, [thread?.chat.id, thread?.messages.length, pending])
  return (
    <>
      {thread && !writable ? <p className={styles.readOnly}><Lock aria-hidden="true" />Read only · {thread.chat.owner_name}</p> : null}
      <div role="log" tabIndex={0} aria-label="Conversation" className={styles.log} ref={log}>
        {thread?.messages.map((message, index) => (
          <div key={`${thread.chat.id}:${index}`} className={styles.message}>
            <div className={styles.author}>
              <strong>{message.role === "assistant" ? "Assistant" : writable ? "You" : thread.chat.owner_name}</strong>
              <time dateTime={message.created_at}>{formatDateTime(message.created_at)}</time>
            </div>
            <p>{message.content}</p>
            {message.role === "assistant" && message.action ? (
              writable && index === thread.messages.length - 1 && !pending ? (
                <ActionReview action={message.action} proposalId={`chat:${thread.chat.id}:${index}`} />
              ) : (
                <p className={styles.detail}>Proposed {message.action.operation} of {message.action.resource_name}</p>
              )
            ) : null}
          </div>
        ))}
        {pending ? (
          <div className={styles.message}>
            <strong>You</strong>
            <p>{pending}</p>
            <Status tone="progress" label="Waiting for a reply…" />
          </div>
        ) : null}
      </div>
    </>
  )
}
