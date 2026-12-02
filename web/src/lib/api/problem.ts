// RFC 9457 problem details, matching the server's error mapping in crates/core/src/error.rs.

export type ErrorCode =
  | "invalid_input"
  | "not_found"
  | "already_exists"
  | "conflict"
  | "unauthenticated"
  | "permission_denied"
  | "policy_violation"
  | "precondition_failed"
  | "rate_limited"
  | "cancelled"
  | "timeout"
  | "unavailable"
  | "internal"

export interface FieldError {
  field: string
  code: string
  message: string
}

export interface ProblemDetails {
  type: string
  title: string
  status: number
  detail?: string
  instance?: string
  code?: ErrorCode | (string & {})
  errors?: FieldError[]
  [extension: string]: unknown
}

export const PROBLEM_CONTENT_TYPE = "application/problem+json"

export function isProblemDetails(value: unknown): value is ProblemDetails {
  if (typeof value !== "object" || value === null) return false
  const record = value as Record<string, unknown>
  return typeof record.title === "string" && typeof record.status === "number"
}

export class ApiError extends Error {
  readonly status: number
  readonly problem: ProblemDetails

  constructor(problem: ProblemDetails) {
    super(problem.detail ?? problem.title)
    this.name = "ApiError"
    this.status = problem.status
    this.problem = problem
  }

  get code(): string | undefined {
    return this.problem.code
  }

  get fieldErrors(): FieldError[] {
    return this.problem.errors ?? []
  }

  // Authentication flows add a machine-readable reason next to the code.
  get reason(): string | undefined {
    return typeof this.problem.reason === "string" ? this.problem.reason : undefined
  }

  // Seconds to wait, from `retry_after` or the Retry-After header.
  get retryAfter(): number | undefined {
    const value = this.problem.retry_after
    return typeof value === "number" && Number.isFinite(value) ? value : undefined
  }

  fieldError(field: string): string | undefined {
    return this.fieldErrors.find((error) => error.field === field || error.field.endsWith(`/${field}`))?.message
  }
}

export class NetworkError extends Error {
  constructor(cause: unknown) {
    super("Couldn't reach the Kubeify API. Check your connection and try again.", { cause })
    this.name = "NetworkError"
  }
}

export function problemFromResponse(response: Response, body: unknown): ProblemDetails {
  if (isProblemDetails(body)) {
    const header = Number(response.headers.get("Retry-After"))
    if (body.retry_after === undefined && Number.isFinite(header) && header > 0) return { ...body, retry_after: header }
    return body
  }
  return {
    type: "about:blank",
    title: response.statusText || "Request failed",
    status: response.status,
    detail: typeof body === "string" && body.length > 0 ? body : undefined,
  }
}
