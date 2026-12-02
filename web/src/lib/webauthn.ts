// The server sends WebAuthn options as JSON with base64url binary fields (webauthn-rs).
// Browsers with the JSON helpers parse them directly; older ones get the fields decoded here.

type JsonObject = Record<string, unknown>

function fromBase64Url(value: string): ArrayBuffer {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=")
  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes.buffer
}

function toBase64Url(buffer: ArrayBuffer | ArrayBufferView): string {
  const bytes = buffer instanceof ArrayBuffer ? new Uint8Array(buffer) : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
  let binary = ""
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

type PublicKeyCredentialStatic = typeof PublicKeyCredential & {
  parseRequestOptionsFromJSON?: (options: JsonObject) => PublicKeyCredentialRequestOptions
  parseCreationOptionsFromJSON?: (options: JsonObject) => PublicKeyCredentialCreationOptions
}

export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function" && Boolean(navigator.credentials)
}

export async function conditionalMediationAvailable(): Promise<boolean> {
  if (!passkeysSupported()) return false
  const check = (PublicKeyCredential as unknown as { isConditionalMediationAvailable?: () => Promise<boolean> }).isConditionalMediationAvailable
  return check ? check.call(PublicKeyCredential).catch(() => false) : false
}

function publicKeyOf(options: JsonObject): JsonObject {
  const inner = options.publicKey
  return inner && typeof inner === "object" ? (inner as JsonObject) : options
}

function decodeDescriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(list)) return undefined
  return list.map((item: JsonObject) => ({ ...item, id: fromBase64Url(String(item.id)) }) as PublicKeyCredentialDescriptor)
}

function requestOptions(json: JsonObject): PublicKeyCredentialRequestOptions {
  const ctor = PublicKeyCredential as PublicKeyCredentialStatic
  if (ctor.parseRequestOptionsFromJSON) return ctor.parseRequestOptionsFromJSON(json)
  return {
    ...(json as unknown as PublicKeyCredentialRequestOptions),
    challenge: fromBase64Url(String(json.challenge)),
    allowCredentials: decodeDescriptors(json.allowCredentials),
  }
}

function creationOptions(json: JsonObject): PublicKeyCredentialCreationOptions {
  const ctor = PublicKeyCredential as PublicKeyCredentialStatic
  if (ctor.parseCreationOptionsFromJSON) return ctor.parseCreationOptionsFromJSON(json)
  const user = json.user as JsonObject
  return {
    ...(json as unknown as PublicKeyCredentialCreationOptions),
    challenge: fromBase64Url(String(json.challenge)),
    user: { ...(user as unknown as PublicKeyCredentialUserEntity), id: fromBase64Url(String(user.id)) },
    excludeCredentials: decodeDescriptors(json.excludeCredentials),
  }
}

function credentialJson(credential: PublicKeyCredential): JsonObject {
  const withJson = credential as PublicKeyCredential & { toJSON?: () => JsonObject }
  if (typeof withJson.toJSON === "function") return withJson.toJSON()
  const response = credential.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse
  const encoded: JsonObject = { clientDataJSON: toBase64Url(response.clientDataJSON) }
  if ("attestationObject" in response && response.attestationObject) encoded.attestationObject = toBase64Url(response.attestationObject)
  if ("authenticatorData" in response && response.authenticatorData) encoded.authenticatorData = toBase64Url(response.authenticatorData)
  if ("signature" in response && response.signature) encoded.signature = toBase64Url(response.signature)
  if ("userHandle" in response && response.userHandle) encoded.userHandle = toBase64Url(response.userHandle)
  if (typeof response.getTransports === "function") encoded.transports = response.getTransports()
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: encoded,
    clientExtensionResults: credential.getClientExtensionResults(),
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
  }
}

export class PasskeyCancelled extends Error {
  constructor() {
    super("The passkey prompt was closed.")
    this.name = "PasskeyCancelled"
  }
}

function rethrow(error: unknown): never {
  if (error instanceof DOMException && (error.name === "NotAllowedError" || error.name === "AbortError")) throw new PasskeyCancelled()
  throw error
}

// Asks the browser for an assertion. `conditional` shows passkeys in the email field's autofill.
export async function getPasskey(options: object, { conditional = false, signal }: { conditional?: boolean; signal?: AbortSignal } = {}) {
  const json = options as JsonObject
  const publicKey = requestOptions(publicKeyOf(json))
  try {
    const credential = (await navigator.credentials.get({
      publicKey,
      signal,
      ...(conditional ? { mediation: "conditional" as CredentialMediationRequirement } : {}),
    })) as PublicKeyCredential | null
    if (!credential) throw new PasskeyCancelled()
    return credentialJson(credential)
  } catch (error) {
    return rethrow(error)
  }
}

export async function createPasskey(options: object) {
  const publicKey = creationOptions(publicKeyOf(options as JsonObject))
  try {
    const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null
    if (!credential) throw new PasskeyCancelled()
    return credentialJson(credential)
  } catch (error) {
    return rethrow(error)
  }
}
