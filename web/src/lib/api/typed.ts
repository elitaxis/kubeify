import createClient, { type Middleware } from "openapi-fetch"
import { CSRF_HEADER, csrfToken, needsCsrf } from "./csrf"
import { ApiError, PROBLEM_CONTENT_TYPE, problemFromResponse } from "./problem"
import type { paths } from "./schema"

const sameOriginApi: Middleware = {
  onRequest({ request }) {
    if (!request.headers.has("Accept")) request.headers.set("Accept", `application/json, ${PROBLEM_CONTENT_TYPE}`)
    if (needsCsrf(request.method)) {
      const token = csrfToken()
      if (token) request.headers.set(CSRF_HEADER, token)
    }
    return request
  },
  async onResponse({ response }) {
    if (response.ok) return response
    const type = response.headers.get("Content-Type") ?? ""
    const body: unknown = type.includes("json") ? await response.clone().json().catch(() => undefined) : undefined
    throw new ApiError(problemFromResponse(response, body))
  },
}

// Paths in the generated schema already start with /api/v1, so the base is the origin.
export const typedApi = createClient<paths>({ baseUrl: "", credentials: "include" })
typedApi.use(sameOriginApi)
