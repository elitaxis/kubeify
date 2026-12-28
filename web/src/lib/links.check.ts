// Checked by `pnpm typecheck` only: links to pages that don't exist, or without their ids, must not compile.
import { linkTo, type AppLink, type StaticPath } from "./links"

export const checks: { links: AppLink[]; path: StaticPath } = {
  links: [
    linkTo({ to: "/projects/$projectId", params: { projectId: "x" } }),
    { to: "/projects" },
    // @ts-expect-error -- no such page
    linkTo({ to: "/nope" }),
    // @ts-expect-error -- the id is missing
    linkTo({ to: "/projects/$projectId" }),
    // @ts-expect-error -- the id has another name
    linkTo({ to: "/projects/$projectId", params: { id: "x" } }),
    // @ts-expect-error -- no such page
    { to: "/nope" },
  ],
  // @ts-expect-error -- a page with an id is not a static path
  path: "/projects/$projectId",
}
