import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { Notice } from "@/components/ui/notice"
import { ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { AppLink } from "@/lib/links"

// A thing that doesn't exist (404), or an ID that can't name one (400, 422): trying again can't help.
export function isNotFound(error: unknown): boolean {
  return error instanceof ApiError && [400, 404, 422].includes(error.status)
}

export interface NotFoundTarget {
  // "Server", "Cluster": the page title reads "Server not found".
  what: string
  // Where to go instead: the list it would have been in.
  link: AppLink
  label: string
}

// The page body for a deep link to something that's gone or was never visible to this person.
export function NotFoundNotice({ link, label }: Pick<NotFoundTarget, "link" | "label">) {
  return (
    <Notice
      title="It was removed, or you don’t have access to it."
      action={
        <Link {...link} className="link">
          {label}
        </Link>
      }
    />
  )
}

// `notFound` turns a 404 (or an ID the API can't read) into "removed, or no access" with a way out instead
// of a Try again that can't help.
export function LoadError({ error, onRetry, what = "this page", notFound }: { error: unknown; onRetry: () => void; what?: string; notFound?: NotFoundTarget }) {
  if (notFound && isNotFound(error)) return <NotFoundNotice link={notFound.link} label={notFound.label} />
  return (
    <Notice
      tone="danger"
      title={`Couldn’t load ${what}`}
      live
      action={
        <Button size="sm" onClick={onRetry}>
          Try again
        </Button>
      }
    >
      {errorMessage(error)}
    </Notice>
  )
}
