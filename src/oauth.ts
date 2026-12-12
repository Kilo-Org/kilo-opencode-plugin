import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http"
import type { AddressInfo } from "node:net"
import { Clock, Context, Deferred, Effect, Exit, Option, Schema } from "effect"
import { FetchHttpClient, HttpClient, HttpClientRequest, HttpClientResponse } from "effect/http"
import { Credential, Integration } from "@opencode/plugin/effect"

export const issuer = "https://uts.kiloapps.io"
export const clientID = `${issuer}/oauth/clients/opencode`
export const consentURL = `${issuer}/signin/apps`
export const resource = "https://ai-gateway.kilo.ai"
const canonicalGateway = `${resource}/api/v1`
const consentNotice = `You can withdraw Kilo consent at ${consentURL}.`
export const integrationID = "kilo"
export const browserMethodID = Integration.MethodID.make("kilo-browser")
export const deviceMethodID = Integration.MethodID.make("kilo-device")
const inferenceScope = "kilo-gateway:inference"
const profileScope = "kilo-gateway:profile.read"
const scope = `${inferenceScope} ${profileScope}`
const target = { scope, resource }
const reconnectMessage = "Kilo sign-in needs to be renewed. Reconnect Kilo to continue."
const exchangeMessage = "Kilo could not confirm authorization. Start a new sign-in."

export type OAuthAuthorization = {
  readonly url: string
  readonly instructions: string
  readonly notice?: string
  readonly expiresAt?: number
} & (
  | {
      readonly mode: "auto"
      readonly callback: Effect.Effect<Credential.OAuth, unknown>
      readonly submit?: (redirect: string) => Effect.Effect<void, unknown>
    }
  | {
      readonly mode: "code"
      readonly callback: (code: string) => Effect.Effect<Credential.OAuth, unknown>
    }
)

const text = Schema.NonEmptyString
const seconds = Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 2_147_483 }))
const Token = Schema.Struct({
  refresh_token: text,
  sub: Schema.optionalKey(text),
  org: Schema.optionalKey(text),
  organization_id: Schema.optionalKey(text),
  issued_tokens: Schema.Array(
    Schema.Struct({
      scope: Schema.String,
      token_type: Schema.Literal("Bearer"),
      access_token: text,
      expires_in: seconds,
    }),
  ),
})
const Device = Schema.Struct({
  device_code: text,
  user_code: text,
  verification_uri: Schema.Literal(`${issuer}/device`),
  expires_in: seconds,
  interval: seconds,
})
const OAuthError = Schema.Struct({ error: Schema.String })
const Profile = Schema.Struct({
  account: Schema.Struct({ name: Schema.NullOr(Schema.String), email: Schema.NullOr(Schema.String) }),
  organization: Schema.NullOr(Schema.Struct({ name: text })),
})
const rotation = Schema.Union([
  Schema.Struct({ state: Schema.Literal("ready") }),
  Schema.Struct({ state: Schema.Literal("inFlight") }),
  Schema.Struct({
    state: Schema.Literal("cooldown"),
    retryAt: Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 8.64e15 })),
  }),
  Schema.Struct({ state: Schema.Literal("reconnect") }),
])
type Rotation = typeof rotation.Type
const decodeRotation = Schema.decodeUnknownOption(rotation)
const decodeLabel = Schema.decodeUnknownOption(Schema.String)
const decodeText = Schema.decodeUnknownOption(text)
const ready: Rotation = { state: "ready" }

const rotationOf = (value: Credential.OAuth): Rotation =>
  Option.getOrElse(decodeRotation(value.metadata?.rotation), () => ({ state: "reconnect" }))

const withRotation = (value: Credential.OAuth, next: Rotation): Credential.OAuth => ({
  ...value,
  metadata: { ...value.metadata, rotation: next },
})

export const needsRefresh = (value: Credential.OAuth) => rotationOf(value).state !== "ready"

export const label = (value: Credential.OAuth): string | undefined => {
  const stored = Option.getOrUndefined(decodeLabel(value.metadata?.label))
  return stored?.trim() ? stored.trim() : undefined
}

export const random = (bytes = 32) =>
  Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString("base64url")

export const pkce = Effect.gen(function* () {
  const verifier = random(32)
  const digest = yield* Effect.promise(() => crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)))
  return { verifier, challenge: Buffer.from(digest).toString("base64url") }
})

export const withoutRedirects = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.contextWith((context: Context.Context<never>) =>
    effect.pipe(
      Effect.provideService(FetchHttpClient.RequestInit, {
        ...Context.getOrUndefined(context, FetchHttpClient.RequestInit),
        redirect: "manual",
      }),
    ),
  )

function post(http: HttpClient.HttpClient, path: string, form: Record<string, string>) {
  return http
    .execute(HttpClientRequest.post(`${issuer}${path}`).pipe(HttpClientRequest.bodyUrlParams({ client_id: clientID, ...form })))
    .pipe(withoutRedirects)
}

const selection = (tokens: typeof Token.Type, wanted: string) => {
  const matches = tokens.issued_tokens.filter((token) => token.scope === wanted)
  return matches.length === 1 ? matches[0] : undefined
}

const tokenOrg = (tokens: typeof Token.Type) => tokens.org ?? tokens.organization_id

const valueFrom = Effect.fnUntraced(function* (tokens: typeof Token.Type, methodID: Credential.OAuth["methodID"]) {
  const inference = selection(tokens, inferenceScope)
  if (!inference) return yield* Effect.fail(new Error(exchangeMessage))
  const created = Credential.OAuth.make({
    type: "oauth",
    methodID,
    access: inference.access_token,
    refresh: tokens.refresh_token,
    expires: (yield* Clock.currentTimeMillis) + inference.expires_in * 1000,
    metadata: {
      ...(tokens.sub ? { sub: tokens.sub } : {}),
      ...(tokenOrg(tokens) ? { org: tokenOrg(tokens) } : {}),
    },
  })
  return withRotation(created, ready)
})

function profileLabel(http: HttpClient.HttpClient, token: string) {
  return http
    .execute(HttpClientRequest.get(`${canonicalGateway}/profile`).pipe(HttpClientRequest.bearerToken(token)))
    .pipe(
      withoutRedirects,
      Effect.flatMap(HttpClientResponse.filterStatusOk),
      Effect.flatMap(HttpClientResponse.schemaBodyJson(Profile)),
      Effect.map(({ account, organization }) => {
        const name = account.name?.trim() || account.email?.trim()
        const context = organization === null ? "Personal" : organization.name.trim()
        return name && context ? `${name} (${context})` : undefined
      }),
      Effect.timeout("5 seconds"),
      Effect.orElseSucceed(() => undefined),
    )
}

const authorized = Effect.fnUntraced(function* (
  http: HttpClient.HttpClient,
  tokens: typeof Token.Type,
  methodID: Credential.OAuth["methodID"],
) {
  const value = yield* valueFrom(tokens, methodID)
  const profile = selection(tokens, profileScope)
  if (!profile || profile.access_token === value.access) return value
  const found = yield* profileLabel(http, profile.access_token)
  return found === undefined ? value : { ...value, metadata: { ...value.metadata, label: found } }
})

const escapeHtml = (value: string) =>
  value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;")

const page = (headline: string, message: string, detail?: string) => `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>${escapeHtml(headline)} - Kilo</title></head>
<body>
<main>
<h1>${escapeHtml(headline)}</h1>
<p>${escapeHtml(message)}</p>
${detail ? `<pre>${escapeHtml(detail)}</pre>` : ""}
</main>
<script>setTimeout(function(){try{window.close()}catch(e){}},2500)</script>
</body>
</html>`

const successPage = page("Authorization received", "Return to OpenCode to finish connecting. You can close this window.")
const errorPage = (detail: string) =>
  page("Authorization failed", "Close this window and try again from OpenCode.", detail)
const cancelledPage = page("Authorization cancelled", "You didn't connect OpenCode to Kilo. You can close this window.")

interface PendingCallback {
  readonly code: string
  readonly params: URLSearchParams
  readonly response?: ServerResponse
}

const callbackError = (params: URLSearchParams, state: string): string | undefined => {
  if (params.getAll("state").length !== 1 || params.get("state") !== state) return "Invalid OAuth state"
  if (params.getAll("iss").length !== 1 || params.get("iss") !== issuer) return "Invalid Kilo issuer"
  if (params.has("error")) return "Kilo authorization was denied. Start a new sign-in."
  if (params.getAll("code").length !== 1 || !params.get("code")?.trim()) return "Missing Kilo authorization code"
  return undefined
}

const listen = (server: Server) =>
  Effect.callback<number, Error>((resume) => {
    const onError = (error: Error) => resume(Effect.fail(error))
    server.once("error", onError)
    server.listen(0, "127.0.0.1", () => {
      server.off("error", onError)
      resume(Effect.succeed((server.address() as AddressInfo).port))
    })
  })

const answer = (response: ServerResponse | undefined, error?: string) =>
  Effect.sync(() =>
    response
      ?.writeHead(error ? 400 : 200, { "Content-Type": "text/html" })
      .end(error ? errorPage(error) : successPage),
  )

const codeFlow = Effect.gen(function* () {
  const { verifier, challenge } = yield* pkce
  const state = random(32)
  const pending = yield* Deferred.make<PendingCallback, Error>()
  const server = createServer((request: IncomingMessage, response: ServerResponse) => {
    let url: URL
    try {
      url = new URL(request.url ?? "/", "http://127.0.0.1")
    } catch {
      response.writeHead(404).end()
      return
    }
    if (request.method !== "GET" || url.pathname !== "/callback") {
      response.writeHead(404).end()
      return
    }
    if (url.searchParams.get("state") !== state) {
      response.writeHead(400, { "Content-Type": "text/html" }).end(errorPage("Invalid OAuth state"))
      return
    }
    const error = callbackError(url.searchParams, state)
    if (error) {
      const cancelled = url.searchParams.get("error") === "access_denied"
      response.writeHead(400, { "Content-Type": "text/html" }).end(cancelled ? cancelledPage : errorPage(error))
      Deferred.doneUnsafe(pending, Exit.fail(new Error(error)))
      return
    }
    if (
      !Deferred.doneUnsafe(
        pending,
        Exit.succeed({ code: url.searchParams.get("code") ?? "", params: url.searchParams, response }),
      )
    )
      response.writeHead(409).end("OAuth callback already received")
  })
  yield* Effect.addFinalizer(() =>
    Effect.sync(() => {
      server.close()
      server.closeAllConnections()
    }),
  )
  const port = yield* listen(server)
  const redirect = `http://127.0.0.1:${port}/callback`
  const redirectOrigin = new URL(redirect).origin
  const callback = <A, E, R>(exchange: (received: PendingCallback) => Effect.Effect<A, E, R>) =>
    Effect.gen(function* () {
      const received = yield* Deferred.await(pending)
      const respond = (error?: string) => answer(received.response, error)
      return yield* exchange(received).pipe(
        Effect.tap(() => respond()),
        Effect.tapError((error) => respond(error instanceof Error ? error.message : "Kilo sign-in failed")),
        Effect.onInterrupt(() => Effect.sync(() => received.response?.destroy())),
      )
    })
  const submit = (pasted: string) =>
    Effect.gen(function* () {
      const text = pasted.trim()
      let url: URL | undefined
      try {
        url = new URL(text)
      } catch {
        url = undefined
      }
      if (!url || url.origin !== redirectOrigin || url.pathname !== "/callback" || url.username || url.password)
        return yield* Effect.fail(new Error("Paste the full Kilo callback URL for this sign-in."))
      if (url.searchParams.get("state") !== state)
        return yield* Effect.fail(new Error("This URL belongs to a different sign-in"))
      const error = callbackError(url.searchParams, state)
      if (error) {
        yield* Deferred.fail(pending, new Error(error))
        return
      }
      yield* Deferred.succeed(pending, { code: url.searchParams.get("code") ?? "", params: url.searchParams })
    }).pipe(Effect.asVoid)
  return { verifier, challenge, state, redirect, callback, submit }
})

export const browser = Effect.fnUntraced(function* (http: HttpClient.HttpClient) {
  const flow = yield* codeFlow.pipe(
    Effect.mapError(() => new Error("Could not open the local Kilo callback. Try signing in with a device code.")),
  )
  const query = new URLSearchParams({
    ...target,
    client_id: clientID,
    response_type: "code",
    redirect_uri: flow.redirect,
    state: flow.state,
    code_challenge: flow.challenge,
    code_challenge_method: "S256",
  })
  const authorization: OAuthAuthorization = {
    mode: "auto",
    url: `${issuer}/authorize?${query}`,
    instructions: "Sign in to Kilo in your browser, or paste the full callback URL.",
    notice: consentNotice,
    callback: flow.callback(({ code }) =>
      post(http, "/token", {
        ...target,
        grant_type: "authorization_code",
        code,
        redirect_uri: flow.redirect,
        code_verifier: flow.verifier,
      }).pipe(
        Effect.flatMap(HttpClientResponse.filterStatusOk),
        Effect.flatMap(HttpClientResponse.schemaBodyJson(Token)),
        Effect.timeout("10 seconds"),
        Effect.mapError(() => new Error(exchangeMessage)),
        Effect.flatMap((tokens) => authorized(http, tokens, browserMethodID)),
      ),
    ),
    submit: flow.submit,
  }
  return authorization
})

export const device = Effect.fnUntraced(function* (http: HttpClient.HttpClient) {
  const found = yield* post(http, "/device_authorization", { scope }).pipe(
    Effect.flatMap(HttpClientResponse.filterStatusOk),
    Effect.flatMap(HttpClientResponse.schemaBodyJson(Device)),
    Effect.timeout("10 seconds"),
    Effect.mapError(() => new Error("Kilo could not start device sign-in. Try again.")),
  )
  const expiresAt = (yield* Clock.currentTimeMillis) + found.expires_in * 1000
  const callback = Effect.gen(function* () {
    const expired = new Error("The Kilo device code expired. Start a new sign-in.")
    let delay = found.interval * 1000
    for (;;) {
      const remaining = expiresAt - (yield* Clock.currentTimeMillis)
      if (remaining <= delay) {
        if (remaining > 0) yield* Effect.sleep(remaining)
        return yield* Effect.fail(expired)
      }
      yield* Effect.sleep(delay)
      const time = expiresAt - (yield* Clock.currentTimeMillis)
      if (time <= 0) return yield* Effect.fail(expired)
      const result = yield* post(http, "/token", {
        ...target,
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: found.device_code,
      }).pipe(
        Effect.flatMap(
          Effect.fnUntraced(function* (response) {
            if (response.status === 200) return yield* HttpClientResponse.schemaBodyJson(Token)(response)
            if (response.status === 400 || response.status === 429) {
              const error = yield* HttpClientResponse.schemaBodyJson(OAuthError)(response)
              return { ...error, status: response.status }
            }
            return yield* Effect.fail(new Error(exchangeMessage))
          }),
        ),
        Effect.timeout(Math.min(time, 10_000)),
        Effect.mapError(() => new Error(exchangeMessage)),
      )
      if (!("error" in result)) return yield* authorized(http, result, deviceMethodID)
      if (result.status === 400 && result.error === "authorization_pending") continue
      if (result.error === "slow_down") {
        delay += 5000
        continue
      }
      if (result.error === "expired_token") return yield* Effect.fail(expired)
      return yield* Effect.fail(
        new Error(
          result.error === "access_denied" ? "Kilo device sign-in was denied. Start a new sign-in." : exchangeMessage,
        ),
      )
    }
  })
  const authorization: OAuthAuthorization = {
    mode: "auto",
    url: found.verification_uri,
    instructions: `Enter code: ${found.user_code}`,
    notice: consentNotice,
    expiresAt,
    callback,
  }
  return authorization
})

function retryAt(value: string | undefined, now: number) {
  const hint = value?.trim()
  if (hint && /^\d+$/.test(hint)) {
    const at = now + Number(hint) * 1000
    if (Number.isSafeInteger(at) && at <= 8.64e15) return at
  } else if (hint) {
    const date = new Date(hint)
    const at = date.getTime()
    if (Number.isFinite(at) && date.toUTCString() === hint) return Math.max(now, at)
  }
  return now + 30_000
}

function cooldownError(at: number) {
  return new Error(`Kilo is temporarily unavailable. Retry after ${new Date(at).toISOString()}.`)
}

export const refresh = Effect.fnUntraced(function* (http: HttpClient.HttpClient, value: Credential.OAuth) {
  const state = rotationOf(value)
  if (state.state === "reconnect" || state.state === "inFlight" || !value.refresh)
    return yield* Effect.fail(new Error(reconnectMessage))
  if (state.state === "cooldown" && state.retryAt > (yield* Clock.currentTimeMillis))
    return yield* Effect.fail(cooldownError(state.retryAt))
  const result = yield* post(http, "/token", {
    ...target,
    grant_type: "refresh_token",
    refresh_token: value.refresh,
  }).pipe(
    Effect.flatMap(
      Effect.fnUntraced(function* (response) {
        if (response.status === 200) return yield* HttpClientResponse.schemaBodyJson(Token)(response)
        if (response.status !== 400 && response.status !== 429) return yield* Effect.fail(new Error(reconnectMessage))
        const body = yield* HttpClientResponse.schemaBodyJson(OAuthError)(response)
        return { error: body.error, status: response.status, retryAfter: response.headers["retry-after"] }
      }),
    ),
    Effect.timeout("10 seconds"),
    Effect.mapError(() => new Error(reconnectMessage)),
  )
  if (!("error" in result)) {
    const next = yield* valueFrom(result, value.methodID).pipe(Effect.mapError(() => new Error(reconnectMessage)))
    if (next.refresh === value.refresh) return yield* Effect.fail(new Error(reconnectMessage))
    const previousSub = Option.getOrUndefined(decodeText(value.metadata?.sub))
    const previousOrg = Option.getOrUndefined(decodeText(value.metadata?.org))
    const nextSub = Option.getOrUndefined(decodeText(next.metadata?.sub))
    const nextOrg = Option.getOrUndefined(decodeText(next.metadata?.org))
    if ((previousSub && nextSub && previousSub !== nextSub) || (previousOrg && nextOrg && previousOrg !== nextOrg))
      return yield* Effect.fail(new Error(reconnectMessage))
    return { ...next, metadata: { ...value.metadata, ...next.metadata } }
  }
  if (result.status === 429 && result.error === "temporarily_unavailable") {
    const at = retryAt(result.retryAfter, yield* Clock.currentTimeMillis)
    return yield* Effect.fail(cooldownError(at))
  }
  return yield* Effect.fail(new Error(reconnectMessage))
})

export const revoke = Effect.fnUntraced(function* (http: HttpClient.HttpClient, value: Credential.OAuth) {
  if (!value.refresh || (value.refresh.startsWith("eyJ") && value.refresh.split(".").length === 3)) return
  yield* post(http, "/revoke", { token: value.refresh }).pipe(
    Effect.flatMap(HttpClientResponse.filterStatusOk),
    Effect.timeout("5 seconds"),
    Effect.mapError(() => new Error("Kilo revocation was not confirmed.")),
  )
})
