import { linkOptions, type LinkOptions, type RegisteredRouter, type ValidateLinkOptions } from "@tanstack/react-router"
import type { FileRouteTypes } from "@/routeTree.gen"
import { parseSearch, stringifySearch } from "./search"

type WithoutParams<Path> = Path extends `${string}$${string}` ? never : Path

// The address of a page without ids in it ("/settings/members"). Navigation lists are made of these.
export type StaticPath = WithoutParams<FileRouteTypes["to"]>

// Where a link goes, as data: what lists, tables and commands hand to <Link {...link}> or navigate(link).
// Make one with `linkTo`, which checks the path, its ids and its search parameters against the routes.
export type AppLink = Pick<LinkOptions, "to" | "params" | "search" | "hash">

export function linkTo<const Options>(options: ValidateLinkOptions<RegisteredRouter, Options>): AppLink {
  return linkOptions(options as never) as AppLink
}

// A link to an in-app address that only exists as text: a return path, or a link the API sent. It is not checked
// against the routes; an unknown one shows "Page not found".
export function linkFromAddress(address: string): AppLink {
  const url = new URL(address, "http://in.app")
  return { to: url.pathname, search: parseSearch(url.search), hash: url.hash.slice(1) } as AppLink
}

// The address a link leads to, for comparing links and for the few places that need text.
export function addressOf(link: AppLink): string {
  const { to, params, search, hash } = link as { to: string; params?: Record<string, unknown>; search?: Record<string, unknown>; hash?: string }
  const path = to.replace(/\$(\w+)/g, (_, name: string) => encodeURIComponent(String(params?.[name])))
  return `${path}${stringifySearch(search ?? {})}${hash ? `#${hash}` : ""}`
}
