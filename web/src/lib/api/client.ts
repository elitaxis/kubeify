import { CSRF_HEADER, csrfToken, needsCsrf, rememberCsrfToken } from "./csrf"
import { ApiError, NetworkError, PROBLEM_CONTENT_TYPE, problemFromResponse } from "./problem"

export const API_BASE = "/api/v1"

// Request bodies are serialized as JSON unless they are FormData or a Blob.
type Json = object | string | number | boolean | null

export interface ApiRequestInit extends Omit<RequestInit, "body"> {
  body?: Json | FormData | Blob
  query?: Record<string, string | number | boolean | undefined>
}

function buildUrl(path: string, query: ApiRequestInit["query"]): string {
  const url = `${API_BASE}${path.startsWith("/") ? path : `/${path}`}`
  if (!query) return url
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined) params.set(key, String(value))
  }
  const search = params.toString()
  return search ? `${url}?${search}` : url
}

export function withApiHeaders(method: string, headers: HeadersInit | undefined, hasJsonBody: boolean): Headers {
  const result = new Headers(headers)
  if (!result.has("Accept")) result.set("Accept", `application/json, ${PROBLEM_CONTENT_TYPE}`)
  if (hasJsonBody && !result.has("Content-Type")) result.set("Content-Type", "application/json")
  if (needsCsrf(method)) {
    const token = csrfToken()
    if (token) result.set(CSRF_HEADER, token)
  }
  return result
}

async function readBody(response: Response): Promise<unknown> {
  if (response.status === 204 || response.status === 205) return undefined
  const type = response.headers.get("Content-Type") ?? ""
  if (type.includes("json")) {
    try {
      return await response.json()
    } catch (error) {
      // Cancelled while the body was still arriving: that's an abort, not an empty answer.
      if (error instanceof DOMException && error.name === "AbortError") throw error
      return undefined
    }
  }
  const text = await response.text()
  return text.length > 0 ? text : undefined
}

type ProblemListener = (error: ApiError, path: string) => void
const problemListeners = new Set<ProblemListener>()

// The session layer listens here to send people to sign-in on a 401 and to enrollment when 2FA is required.
export function onApiProblem(listener: ProblemListener): () => void {
  problemListeners.add(listener)
  return () => problemListeners.delete(listener)
}

export function apiUrl(path: string, query?: ApiRequestInit["query"]): string {
  return buildUrl(path, query)
}

export async function apiFetch<T>(path: string, init: ApiRequestInit = {}): Promise<T> {
  const { body, query, headers, method = "GET", ...rest } = init
  const isJson = body !== undefined && !(body instanceof FormData) && !(body instanceof Blob)

  let response: Response
  try {
    response = await fetch(buildUrl(path, query), {
      ...rest,
      method,
      credentials: "same-origin",
      headers: withApiHeaders(method, headers, isJson),
      body: isJson ? JSON.stringify(body) : (body as BodyInit | undefined),
    })
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error
    throw new NetworkError(error)
  }

  const data = await readBody(response)
  if (!response.ok) {
    const error = new ApiError(problemFromResponse(response, data))
    for (const listener of problemListeners) listener(error, path)
    throw error
  }
  if (data && typeof data === "object" && "csrf_token" in data) {
    const token = (data as { csrf_token?: unknown }).csrf_token
    if (typeof token === "string") rememberCsrfToken(token)
  }
  return data as T
}

export const api = {
  get: <T>(path: string, init?: Omit<ApiRequestInit, "method" | "body">) => apiFetch<T>(path, { ...init, method: "GET" }),
  post: <T>(path: string, body?: Json, init?: Omit<ApiRequestInit, "method" | "body">) =>
    apiFetch<T>(path, { ...init, method: "POST", body }),
  put: <T>(path: string, body?: Json, init?: Omit<ApiRequestInit, "method" | "body">) =>
    apiFetch<T>(path, { ...init, method: "PUT", body }),
  patch: <T>(path: string, body?: Json, init?: Omit<ApiRequestInit, "method" | "body">) =>
    apiFetch<T>(path, { ...init, method: "PATCH", body }),
  delete: <T>(path: string, body?: Json, init?: Omit<ApiRequestInit, "method" | "body">) =>
    apiFetch<T>(path, { ...init, method: "DELETE", body }),
}
