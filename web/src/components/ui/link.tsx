import { createLink, type LinkComponent } from "@tanstack/react-router"
import type { ComponentProps } from "react"

interface AnchorProps extends ComponentProps<"a"> {
  // This link is where the person is: "page" in navigation, "true" for the open row of a list.
  current?: "page" | "true"
}

// The router marks every link whose address the current one starts with as the current page. The shell decides that
// itself (a resource belongs to Projects), so only `current` says it here, never `aria-current`.
function Anchor({ current, "aria-current": _marked, ...props }: AnchorProps) {
  const { "data-status": _status, disabled: _disabled, ...rest } = props as typeof props & { "data-status"?: string; disabled?: boolean }
  return <a {...rest} aria-current={current} />
}

const RouterLink = createLink(Anchor)
const none = {}

// Every link inside the app. `to`, `params` and `search` are checked against the routes; links kept as data are
// spread in: <Link {...link}>.
export const Link: LinkComponent<typeof Anchor> = (props) => <RouterLink activeProps={none} {...props} />
