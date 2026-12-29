import { useSelector } from "@tanstack/react-form"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { announce } from "@/components/ui/announce"
import { Button } from "@/components/ui/button"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { Disclosure } from "@/components/ui/disclosure"
import { useAppForm } from "@/components/ui/app-form"
import { RadioField } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { SkeletonLines } from "@/components/ui/skeleton"
import { ReauthCancelled, useReauth } from "@/features/account/reauth"
import { expiries } from "@/features/account/token-expiry"
import { PermissionChecklist, permissionLabel } from "@/features/settings/permissions"
import { LoadError } from "@/features/shared/load-error"
import screen from "@/features/shared/screens.module.css"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { ApproveOauthRequest, MyPermissions, OauthRedirect, OauthRequest, OauthRequestView, PermissionCatalog } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { clearPendingReturn, pendingReturn } from "@/lib/location"
import { RequireSession, safeReturnTo, useSession, useSignedInUser } from "@/lib/session"
import { linkFromAddress } from "@/lib/links"
import { stringifySearch } from "@/lib/search"
import { AuthHeading, FormError } from "./auth-frame"
import { CONSENT_PATH, granted, isLocalApp, missingProjects, oauthRequest, offerFor, safeRedirect, startingAccess, viewOnly, type Access, type Offer } from "./consent-model"
import styles from "./consent.module.css"

// An app (an AI assistant) sends people here to ask for access to Kubeify as them (OAuth authorization request).
// Nobody is sent back to the app before the server has checked the request, and never when it refuses it.
export function ConsentScreen() {
  return (
    <RequireSession returnAfterEnrolling fallback={<ConsentPlaceholder />}>
      <Consent />
    </RequireSession>
  )
}

export function ConsentPlaceholder() {
  return (
    <div className={styles.page}>
      <SkeletonLines lines={5} label="Loading…" />
    </div>
  )
}

function Refused({ title = "This request can’t be used", children, action }: { title?: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className={styles.page}>
      <AuthHeading title="Can’t connect this app" />
      <Notice tone="danger" title={title} live action={action}>
        {children}
      </Notice>
    </div>
  )
}

// What the server says is wrong, in its own words: no field on this page could show it.
function problemText(error: unknown): string {
  if (error instanceof ApiError && error.status === 422) {
    const messages = [...new Set(Object.values(fieldErrors(error)))]
    if (messages.length > 0) return messages.join(" ")
    if (error.problem.detail) return error.problem.detail
  }
  return errorMessage(error)
}

// The same request can work later: the network, a busy server, or an app's page that didn't answer.
function canRetry(error: unknown): boolean {
  return !(error instanceof ApiError) || error.status === 429 || error.status >= 500
}

interface Checked {
  request: OauthRequest
  view?: OauthRequestView
  error?: unknown
}

// A provider sign-in comes back to this page without the app's request when that was too long for the server to
// keep; this tab still has it.
function pendingRequest(): string | null {
  const target = safeReturnTo(pendingReturn())
  return target.startsWith(`${CONSENT_PATH}?`) ? target : null
}

function Consent() {
  const navigate = useNavigate()
  // This page's own parameters: the address is already the next page's while this one is on its way out.
  const text = useSearch({ from: "/_auth/oauth/authorize", select: stringifySearch })
  const search = useMemo(() => new URLSearchParams(text), [text])
  const request = useMemo(() => oauthRequest(search), [search])
  const bare = text === ""
  const resume = bare ? pendingRequest() : null

  useEffect(() => {
    if (resume) navigate({ ...linkFromAddress(resume), replace: true })
    else if (!bare) clearPendingReturn()
  }, [resume, bare, navigate])

  const usable = request !== null && safeRedirect(request.redirect_uri)
  const [attempt, setAttempt] = useState(0)
  const [checked, setChecked] = useState<Checked | null>(null)
  useEffect(() => {
    if (!request || !usable) return
    let live = true
    api.post<OauthRequestView>("/oauth/authorize/check", request).then(
      (view) => {
        if (live) setChecked({ request, view })
      },
      (error: unknown) => {
        if (live) setChecked({ request, error })
      },
    )
    return () => {
      live = false
    }
  }, [request, usable, attempt])

  const [left, setLeft] = useState<{ allowed: boolean; view: OauthRequestView } | null>(null)

  if (left) return <Left allowed={left.allowed} view={left.view} />
  if (resume) return <ConsentPlaceholder />
  if (!request) return <Refused>The link is incomplete. Go back to the app and start connecting again.</Refused>
  if (!usable) return <Refused>The app’s return address isn’t one Kubeify can open.</Refused>
  const current = checked?.request === request ? checked : null
  if (!current) return <ConsentPlaceholder />
  if (!current.view) {
    const retry = canRetry(current.error)
    return (
      <Refused
        title={retry ? "Couldn’t check this request" : undefined}
        action={
          retry ? (
            <Button
              size="sm"
              onClick={() => {
                setChecked(null)
                setAttempt((value) => value + 1)
              }}
            >
              Try again
            </Button>
          ) : undefined
        }
      >
        {problemText(current.error)}
      </Refused>
    )
  }
  const view = current.view
  return <Ask request={request} view={view} onLeave={(allowed) => setLeft({ allowed, view })} />
}

// The browser is on its way back. An app on this computer takes over without this page going anywhere.
function Left({ allowed, view }: { allowed: boolean; view: OauthRequestView }) {
  const local = isLocalApp(view)
  const title = allowed ? "Access allowed" : "Access denied"
  const next = local ? "Go back to the app. You can close this tab." : `Taking you back to ${view.redirect_host}. If nothing happens, you can close this tab.`
  useEffect(() => {
    announce(`${title}. ${next}`)
  }, [title, next])
  return (
    <div className={styles.page}>
      <AuthHeading title={title} lead={next} />
    </div>
  )
}

function Ask({ request, view, onLeave }: { request: OauthRequest; view: OauthRequestView; onLeave: (allowed: boolean) => void }) {
  const user = useSignedInUser()
  const { signOut } = useSession()
  const catalog = useApi<PermissionCatalog>("/permissions")
  const mine = useApi<MyPermissions>("/me/permissions")
  const offer = useMemo(() => (catalog.data && mine.data ? offerFor(catalog.data, mine.data, user.instance_admin) : null), [catalog.data, mine.data, user.instance_admin])
  const local = isLocalApp(view)

  const facts: DetailItem[] = [
    {
      term: "App",
      value: (
        <>
          <bdi className={styles.name}>{view.client_name}</bdi>
          <span className={screen.note}>The app gave this name itself. Kubeify can’t check it.</span>
        </>
      ),
    },
    ...(view.client_host ? [{ term: "App’s website", value: <Address>{view.client_host}</Address> }] : []),
    {
      term: "Access goes to",
      value: (
        <>
          <Address>{view.redirect_host}</Address>
          {local ? <span className={screen.note}>On this computer</span> : null}
        </>
      ),
    },
    {
      term: "Signed in as",
      value: (
        <>
          <span>{user.email}</span>
          <Button size="sm" variant="ghost" onClick={() => signOut(`${window.location.pathname}${window.location.search}`).catch(() => undefined)}>
            Use another account
          </Button>
        </>
      ),
    },
  ]

  return (
    <div className={styles.page}>
      <AuthHeading
        title="Let this app use Kubeify?"
        lead="It will act as you, with the permissions you choose below."
      />
      <div className={styles.stack}>
        <Notice tone="warning" title={local ? "This gives access to an app on this computer" : `This gives ${view.redirect_host} access to your Kubeify`}>
          Continue only if you just started connecting it yourself. If someone sent you this link, choose Deny.
        </Notice>
        <DetailList label="Who is asking" items={facts} />
        {offer ? (
          <Choices request={request} view={view} offer={offer} onLeave={onLeave} />
        ) : catalog.error || mine.error ? (
          <LoadError error={catalog.error ?? mine.error} onRetry={() => void Promise.all([catalog.reload(), mine.reload()])} what="permissions" />
        ) : (
          <SkeletonLines lines={4} label="Loading permissions…" />
        )}
      </div>
    </div>
  )
}

function Address({ children }: { children: string }) {
  return (
    <span className="mono" translate="no">
      {children}
    </span>
  )
}

function Choices({ request, view, offer, onLeave }: { request: OauthRequest; view: OauthRequestView; offer: Offer; onLeave: (allowed: boolean) => void }) {
  const reauth = useReauth()
  const [start] = useState(() => startingAccess(offer, view))
  const form = useAppForm({
    defaultValues: { access: start.access, selected: start.selected, instance: new Set<string>(), expires_in_days: "90" },
  })
  const { access, selected, instance, expires_in_days: days } = useSelector(form.store, (state) => state.values)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<"allow" | "deny" | null>(null)
  // Set before the first await: two presses in one frame both see the old state.
  const working = useRef(false)

  const asked = view.requested_permissions.length + view.requested_instance_permissions.length
  const unseen = access === "choose" ? missingProjects(offer, selected) : undefined
  const nothingToGive = offer.permissions.length === 0 && offer.instance.length === 0

  const answer = async (kind: "allow" | "deny", send: () => Promise<OauthRedirect>) => {
    if (working.current) return
    working.current = true
    setBusy(kind)
    setError(null)
    try {
      const { redirect_url } = await send()
      if (safeRedirect(redirect_url)) {
        onLeave(kind === "allow")
        window.location.assign(redirect_url)
        return
      }
      setError("Kubeify didn’t open the app’s return address, because it isn’t safe.")
    } catch (caught) {
      if (!(caught instanceof ReauthCancelled)) setError(problemText(caught))
    }
    working.current = false
    setBusy(null)
  }

  const allow = () => {
    const grant = granted(offer, access, selected, instance)
    if (grant.permissions.length === 0 && grant.instance_permissions.length === 0) {
      setError("Choose at least one permission.")
      return
    }
    const body: ApproveOauthRequest = { request, ...grant, expires_in_days: Number(days) }
    // Giving access is a credential change: the server may ask to confirm it's you.
    void answer("allow", () => reauth.run((proof) => api.post<OauthRedirect>("/oauth/authorize", { ...body, ...proof })))
  }

  return (
    <>
      {nothingToGive ? (
        <Notice title="You don’t have any permissions to give">Ask an organization admin to give you a role first.</Notice>
      ) : (
        <>
          <RadioField
            label="What it may do"
            name="access"
            value={access}
            disabled={busy !== null}
            onValueChange={(value) => {
              const next: Access = value === "all" || value === "choose" ? value : "view"
              form.setFieldValue("access", next)
              setError(null)
              if (next !== "choose") form.setFieldValue("instance", new Set<string>())
            }}
            options={[
              { value: "view", label: "View only", description: "It can look, but not change anything. Secret values stay hidden.", disabled: viewOnly(offer).length === 0 },
              { value: "all", label: "Everything I can do", description: "All your permissions in your organizations, which can include deleting things and seeing secrets.", disabled: offer.permissions.length === 0 },
              { value: "choose", label: "Choose permissions", description: start.offered > 0 ? "Starts with what the app asked for." : undefined },
            ]}
          />
          {access === "choose" && offer.permissions.length > 0 ? (
            <div role="group" aria-labelledby="consent-permissions">
              <p id="consent-permissions" className={screen.legend}>
                Permissions
              </p>
              <PermissionChecklist permissions={offer.permissions} selected={selected} onChange={(permissions) => form.setFieldValue("selected", permissions)} disabled={busy !== null} />
            </div>
          ) : null}
          {unseen ? (
            <p className={screen.note}>Without “{permissionLabel(unseen)}”, the app can’t find or change anything in your projects.</p>
          ) : access === "choose" && start.added.length > 0 ? (
            <p className={screen.note}>
              The app needs these to find what it works on, so they start ticked too: {start.added.map((item) => `“${permissionLabel(item)}”`).join(", ")}.
            </p>
          ) : null}
          {access === "choose" && start.heldBack.length > 0 ? (
            <p className={screen.note}>
              The app also asked for permissions that show secrets or cover all of Kubeify: {start.heldBack.map((item) => `“${permissionLabel(item)}”`).join(", ")}. They aren’t ticked. Without them it may ask again, so tick what you want to give.
            </p>
          ) : null}
          {asked > start.offered ? <p className={screen.note}>The app also asked for permissions you can’t give. They are left out.</p> : null}
          {access !== "view" && offer.instance.length > 0 ? (
            <Disclosure title="Permissions for all of Kubeify" summary={instance.size > 0 ? `${instance.size} chosen` : "None chosen"} defaultOpen={start.heldBack.length > 0 && view.requested_instance_permissions.length > 0}>
              <div className={styles.instance}>
                <p className={screen.note}>“Everything I can do” doesn’t include these. Choose them only for an app that should manage Kubeify itself.</p>
                <PermissionChecklist permissions={offer.instance} selected={instance} onChange={(permissions) => form.setFieldValue("instance", permissions)} disabled={busy !== null} />
              </div>
            </Disclosure>
          ) : null}
          <form.AppField name="expires_in_days">
            {(field) => (
              <field.Select
                label="Expires after"
                description="You can disconnect the app at any time under Account → API tokens."
                options={expiries}
                fallback="90"
                name="consent-expiry"
                disabled={busy !== null}
              />
            )}
          </form.AppField>
        </>
      )}
      <div className={styles.actions}>
        {nothingToGive ? null : (
          <Button variant="primary" size="lg" block onClick={allow} pending={busy === "allow"} disabled={busy === "deny"}>
            Allow access
          </Button>
        )}
        <Button size="lg" block onClick={() => void answer("deny", () => api.post<OauthRedirect>("/oauth/authorize/deny", request))} pending={busy === "deny"} disabled={busy === "allow"}>
          Deny
        </Button>
        {error ? <FormError>{error}</FormError> : null}
      </div>
      {reauth.dialog}
    </>
  )
}
