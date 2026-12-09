// The dashboard is a static export (`output: "export"`): one HTML page per route, built once. A route with
// ids in its path (`/resources/[resourceId]`) is built for a single placeholder id, and kubeify-server
// serves that page for every real id (crates/server/src/http/ui.rs maps `/resources/<id>/…` to
// `/resources/_/…`). The page reads the real ids from the address (`useRouteParams`), never from `params`.
export const PLACEHOLDER_PARAM = "_"

export function placeholderParams<K extends string>(...names: K[]): () => Record<K, string>[] {
  return () => [Object.fromEntries(names.map((name) => [name, PLACEHOLDER_PARAM])) as Record<K, string>]
}
