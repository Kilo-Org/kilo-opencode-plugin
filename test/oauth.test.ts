import { describe, expect, test } from "bun:test"
import { createHash } from "node:crypto"
import { Deferred, Effect, Fiber, Layer, type Scope } from "effect"
import { TestClock, TestConsole } from "effect/testing"
import { FetchHttpClient, HttpClient, HttpClientRequest, HttpClientResponse } from "effect/http"
import { Credential } from "@opencode/plugin/effect"
import * as KiloOAuth from "../src/oauth.js"

const issuer = "https://uts.kiloapps.io"
const client_id = `${issuer}/oauth/clients/opencode`
const target = { scope: "kilo-gateway:inference kilo-gateway:profile.read", resource: "https://ai-gateway.kilo.ai" }

const makeRun = <R, E2>(layer: Layer.Layer<R, E2>) =>
  <A, E>(body: Effect.Effect<A, E, R | Scope.Scope>) =>
    Effect.runPromise(
      Effect.gen(function* () {
        const exit = yield* body.pipe(Effect.scoped, Effect.provide(layer), Effect.exit)
        return yield* exit
      }),
    )
const live = makeRun(TestConsole.layer)
const virtual = makeRun(Layer.mergeAll(TestConsole.layer, TestClock.layer()))

const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))

const tokens = () =>
  Response.json({
    access_token: "not-an-inference-token",
    refresh_token: "refresh",
    sub: "user-1",
    organization_id: "org-1",
    issued_tokens: [
      { scope: "kilo-gateway:profile.read", access_token: "profile", token_type: "Bearer", expires_in: 600 },
      { scope: "kilo-gateway:inference", access_token: "inference", token_type: "Bearer", expires_in: 600 },
    ],
  })
const deviceCode = () =>
  Response.json({
    device_code: "device-code",
    user_code: "TEST-CODE",
    verification_uri: `${issuer}/device`,
    verification_uri_complete: `${issuer}/device#user_code=TEST-CODE`,
    expires_in: 60,
    interval: 2,
  })

function fixture(...replies: Array<Response | Effect.Effect<Response>>) {
  const requests: { request: Request; redirect: RequestInit["redirect"]; form: Record<string, string> }[] = []
  const http = HttpClient.make((raw) =>
    Effect.gen(function* () {
      const request = yield* HttpClientRequest.toWeb(raw).pipe(Effect.orDie)
      const init = yield* Effect.serviceOption(FetchHttpClient.RequestInit)
      const form =
        request.method === "POST"
          ? Object.fromEntries(new URLSearchParams(yield* Effect.promise(() => request.text())))
          : {}
      requests.push({ request, form, redirect: init._tag === "Some" ? init.value.redirect : undefined })
      const reply = replies.shift()
      if (!reply) return yield* Effect.die(new Error(`Unexpected request: ${request.url}`))
      return HttpClientResponse.fromWeb(raw, Effect.isEffect(reply) ? yield* reply : reply)
    }),
  )
  return { http, requests }
}

const credential = (input: { refresh?: string; metadata?: Credential.OAuth["metadata"] } = {}): Credential.OAuth =>
  Credential.OAuth.make({
    type: "oauth",
    methodID: KiloOAuth.browserMethodID,
    access: "inference",
    refresh: input.refresh ?? "refresh-old",
    expires: 0,
    metadata: "metadata" in input
      ? input.metadata
      : {
          label: "Tester (Personal)",
          rotation: { state: "ready" },
          sub: "user-1",
          org: "org-1",
        },
  })

const startBrowser = Effect.fnUntraced(function* (http: HttpClient.HttpClient) {
  const login = yield* KiloOAuth.browser(http)
  if (login.mode !== "auto") return yield* Effect.die(new Error("expected an auto authorization"))
  const authorize = new URL(login.url)
  const callback = new URL(authorize.searchParams.get("redirect_uri") ?? "")
  callback.searchParams.set("state", authorize.searchParams.get("state") ?? "")
  callback.searchParams.set("iss", issuer)
  callback.searchParams.set("code", "browser-code")
  return { login, authorize, callback }
})

const startDevice = Effect.fnUntraced(function* (http: HttpClient.HttpClient) {
  const login = yield* KiloOAuth.device(http)
  if (login.mode !== "auto") return yield* Effect.die(new Error("expected an auto authorization"))
  return login
})

test("pkce challenge is the S256 hash of the verifier", () =>
  live(
    Effect.gen(function* () {
      const { verifier, challenge } = yield* KiloOAuth.pkce
      expect(verifier).toHaveLength(43)
      expect(createHash("sha256").update(verifier).digest("base64url")).toBe(challenge)
    }),
  ))

describe("label", () => {
  test("returns the stored profile label trimmed", () => {
    expect(KiloOAuth.label(credential({ metadata: { label: "  Tester (Fixture Org)  " } }))).toBe("Tester (Fixture Org)")
  })

  test("returns undefined without a usable label", () => {
    expect(KiloOAuth.label(credential({ metadata: {} }))).toBeUndefined()
    expect(KiloOAuth.label(credential({ metadata: { label: "   " } }))).toBeUndefined()
    expect(KiloOAuth.label(credential({ metadata: undefined }))).toBeUndefined()
  })
})

describe("browser flow", () => {
  test("validates the loopback callback and exchanges a code only once", () =>
    live(
      Effect.gen(function* () {
        const gate = yield* Deferred.make<void>()
        const posted = yield* Deferred.make<void>()
        const profile = Response.json({
          account: { name: null, email: "tester@example.test" },
          organization: { name: "Fixture Org" },
          balance: 42,
        })
        const { http, requests } = fixture(
          Deferred.succeed(posted, undefined).pipe(Effect.andThen(Deferred.await(gate)), Effect.map(tokens)),
          profile,
        )
        const { login, authorize, callback } = yield* startBrowser(http)
        expect(authorize.origin + authorize.pathname).toBe(`${issuer}/authorize`)
        expect(Object.fromEntries(authorize.searchParams)).toMatchObject({
          ...target,
          client_id,
          response_type: "code",
          code_challenge_method: "S256",
        })
        expect(callback.href).toMatch(/^http:\/\/127\.0\.0\.1:[1-9]\d*\/callback\?/)
        const waiting = yield* login.callback.pipe(Effect.forkScoped)
        const unrelated = new URL(callback)
        unrelated.searchParams.set("state", "other-attempt")
        expect((yield* Effect.promise(() => fetch(unrelated))).status).toBe(400)
        const submit = login.submit ?? (yield* Effect.die(new Error("expected a submit callback")))
        const otherListener = new URL(callback)
        otherListener.pathname = "/wrong-path"
        expect(errorMessage(yield* submit(otherListener.href).pipe(Effect.flip))).toContain("callback URL")
        const otherOrigin = new URL(callback)
        otherOrigin.hostname = "localhost"
        expect(errorMessage(yield* submit(otherOrigin.href).pipe(Effect.flip))).toContain("callback URL")
        expect(requests).toEqual([])

        const first = yield* Effect.promise(() => fetch(callback)).pipe(Effect.forkScoped)
        yield* Deferred.await(posted)
        expect((yield* Effect.promise(() => fetch(callback))).status).toBe(409)
        yield* Deferred.succeed(gate, undefined)
        const page = yield* Fiber.join(first)
        const html = yield* Effect.promise(() => page.text())
        expect(page.status).toBe(200)
        expect(html).toContain("Authorization received")
        expect(html).toContain("Return to OpenCode to finish connecting")
        const value = yield* Fiber.join(waiting)
        expect(value).toMatchObject({
          access: "inference",
          refresh: "refresh",
          metadata: { label: "tester@example.test (Fixture Org)", rotation: { state: "ready" }, sub: "user-1", org: "org-1" },
        })
        expect(requests.map(({ request, redirect }) => [request.url, redirect])).toEqual([
          [`${issuer}/token`, "manual"],
          ["https://ai-gateway.kilo.ai/api/v1/profile", "manual"],
        ])
        const exchange = requests[0]!
        expect(exchange.form).toMatchObject({
          ...target,
          client_id,
          grant_type: "authorization_code",
          code: "browser-code",
          redirect_uri: callback.origin + callback.pathname,
        })
        expect(createHash("sha256").update(exchange.form.code_verifier!).digest("base64url")).toBe(
          authorize.searchParams.get("code_challenge") ?? "",
        )
        expect(exchange.form).not.toHaveProperty("client_secret")
        expect(exchange.request.headers.get("authorization")).toBeNull()
        expect(exchange.request.headers.get("dpop")).toBeNull()
        expect(requests[1]!.request.headers.get("authorization")).toBe("Bearer profile")
      }),
    ))

  for (const [parameter, name, viaSubmit] of [
    ["iss", "wrong issuer", false],
    ["iss", "duplicate issuer", true],
    ["state", "duplicate state", true],
  ] as const) {
    test(`rejects ${name} without exchanging a code`, () =>
      live(
        Effect.gen(function* () {
          const { http, requests } = fixture(tokens())
          const { login, callback } = yield* startBrowser(http)
          if (name === "wrong issuer") callback.searchParams.set(parameter, "https://issuer.example.test")
          else callback.searchParams.append(parameter, callback.searchParams.get(parameter) ?? "")
          const waiter = yield* login.callback.pipe(Effect.flip, Effect.forkScoped)
          if (viaSubmit) {
            const submit = login.submit ?? (yield* Effect.die(new Error("expected a submit callback")))
            yield* submit(callback.href)
          } else expect((yield* Effect.promise(() => fetch(callback))).status).toBe(400)
          expect(errorMessage(yield* Fiber.join(waiter))).toContain(parameter === "iss" ? "issuer" : "state")
          expect(requests).toEqual([])
        }),
      ))
  }

  test("rejects a paste from a different sign-in and keeps waiting", () =>
    live(
      Effect.gen(function* () {
        const { http, requests } = fixture(tokens(), new Response(null, { status: 404 }))
        const { login, callback } = yield* startBrowser(http)
        const submit = login.submit ?? (yield* Effect.die(new Error("expected a submit callback")))
        const wrongState = new URL(callback)
        wrongState.searchParams.set("state", "other-attempt")
        expect(errorMessage(yield* submit(wrongState.href).pipe(Effect.flip))).toContain("different sign-in")
        yield* submit(callback.href)
        const value = yield* login.callback
        expect(value).toMatchObject({ access: "inference", refresh: "refresh" })
        expect(requests).toHaveLength(2)
      }),
    ))

  test("keeps the saved inference grant when the profile cannot be loaded", () =>
    live(
      Effect.gen(function* () {
        const { http, requests } = fixture(
          tokens(),
          new Response(null, { status: 302, headers: { location: "https://outside.example.test" } }),
        )
        const { login, callback } = yield* startBrowser(http)
        const submit = login.submit ?? (yield* Effect.die(new Error("expected a submit callback")))
        yield* submit(callback.href)
        const value = yield* login.callback
        expect(value).toMatchObject({ access: "inference", refresh: "refresh" })
        expect(value.metadata?.label).toBeUndefined()
        expect(requests).toHaveLength(2)
      }),
    ))
})

describe("device flow", () => {
  test("waits before the first poll and adds five seconds per slow_down", () =>
    virtual(
      Effect.gen(function* () {
        const checkpoints = yield* Effect.forEach([0, 1, 2], () => Deferred.make<void>())
        const noticed = (index: number, reply: Response) =>
          Deferred.succeed(checkpoints[index]!, undefined).pipe(Effect.as(reply))
        const { http, requests } = fixture(
          deviceCode(),
          noticed(0, Response.json({ error: "authorization_pending" }, { status: 400 })),
          noticed(1, Response.json({ error: "slow_down" }, { status: 429 })),
          noticed(2, tokens()),
          Response.json({ account: { name: "Tester", email: null }, organization: null }),
        )
        const login = yield* startDevice(http)
        expect(login.url).toBe(`${issuer}/device`)
        expect(login.instructions).toBe("Enter code: TEST-CODE")
        expect(requests[0]!.form).toEqual({ client_id, scope: target.scope })
        const result = yield* login.callback.pipe(Effect.forkScoped)
        yield* TestClock.adjust("1999 millis")
        expect(requests).toHaveLength(1)
        yield* TestClock.adjust("1 millis")
        yield* Deferred.await(checkpoints[0]!)
        yield* TestClock.adjust("1999 millis")
        expect(requests).toHaveLength(2)
        yield* TestClock.adjust("1 millis")
        yield* Deferred.await(checkpoints[1]!)
        yield* TestClock.adjust("6999 millis")
        expect(requests).toHaveLength(3)
        yield* TestClock.adjust("1 millis")
        expect(yield* Fiber.join(result)).toMatchObject({ access: "inference", metadata: { label: "Tester (Personal)" } })
        expect(requests[1]!.form).toEqual({
          ...target,
          client_id,
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          device_code: "device-code",
        })
      }),
    ))

  for (const reply of ["denied", "ambiguous", "unreachable"] as const) {
    test(`does not continue polling after a ${reply} device outcome`, () =>
      virtual(
        Effect.gen(function* () {
          const { http, requests } = fixture(
            deviceCode(),
            reply === "unreachable"
              ? Effect.never
              : Response.json(
                  { error: reply === "denied" ? "access_denied" : "authorization_pending", private: "remote failure body" },
                  { status: reply === "denied" ? 400 : 503 },
                ),
          )
          const login = yield* startDevice(http)
          const result = yield* login.callback.pipe(Effect.flip, Effect.forkScoped)
          yield* TestClock.adjust("20 seconds")
          const error = yield* Fiber.join(result)
          expect(errorMessage(error)).toMatch(/Start a new sign-in/)
          expect(errorMessage(error)).not.toContain("remote failure body")
          expect(requests).toHaveLength(2)
        }),
      ))
  }

  test("rejects a verification URI that is not the bare device URL", () =>
    live(
      Effect.gen(function* () {
        const { http, requests } = fixture(
          Response.json({
            device_code: "device-code",
            user_code: "TEST-CODE",
            verification_uri: "https://issuer.example.test/device",
            expires_in: 60,
            interval: 2,
          }),
        )
        const error = yield* KiloOAuth.device(http).pipe(Effect.flip)
        expect(error.message).toContain("could not start device sign-in")
        expect(requests).toHaveLength(1)
      }),
    ))
})

describe("refresh", () => {
  test("rotates the refresh token and preserves the stored label and identity", () =>
    live(
      Effect.gen(function* () {
        const rotated = Response.json({
          refresh_token: "refresh-new",
          sub: "user-1",
          organization_id: "org-1",
          issued_tokens: [
            { scope: "kilo-gateway:inference", access_token: "inference-new", token_type: "Bearer", expires_in: 600 },
          ],
        })
        const { http, requests } = fixture(rotated)
        const value = yield* KiloOAuth.refresh(http, credential())
        expect(value).toMatchObject({
          access: "inference-new",
          refresh: "refresh-new",
          metadata: { label: "Tester (Personal)", rotation: { state: "ready" }, sub: "user-1", org: "org-1" },
        })
        expect(requests[0]!.form).toMatchObject({
          ...target,
          client_id,
          grant_type: "refresh_token",
          refresh_token: "refresh-old",
        })
        expect(requests[0]!.redirect).toBe("manual")
      }),
    ))

  for (const [name, body] of [
    ["a repeated refresh token", { refresh_token: "refresh-old", sub: "user-1", organization_id: "org-1" }],
    ["a different organization", { refresh_token: "refresh-new", sub: "user-1", organization_id: "org-2" }],
    ["a different subject", { refresh_token: "refresh-new", sub: "user-2", organization_id: "org-1" }],
  ] as const) {
    test(`rejects ${name}`, () =>
      live(
        Effect.gen(function* () {
          const { http } = fixture(
            Response.json({
              ...body,
              issued_tokens: [
                { scope: "kilo-gateway:inference", access_token: "inference-new", token_type: "Bearer", expires_in: 600 },
              ],
            }),
          )
          const error = yield* KiloOAuth.refresh(http, credential()).pipe(Effect.flip)
          expect(error.message).toContain("needs to be renewed")
        }),
      ))
  }

  test("honors Retry-After on a 429 temporarily_unavailable response", () =>
    live(
      Effect.gen(function* () {
        const { http } = fixture(
          Response.json({ error: "temporarily_unavailable" }, { status: 429, headers: { "Retry-After": "7" } }),
        )
        const before = Date.now()
        const error = yield* KiloOAuth.refresh(http, credential()).pipe(Effect.flip)
        const after = Date.now()
        expect(error.message).toContain("temporarily unavailable")
        const match = /Retry after (\S+)\./.exec(error.message)
        expect(match).not.toBeNull()
        const at = new Date(match![1]!).getTime()
        expect(at).toBeGreaterThanOrEqual(before + 6_000)
        expect(at).toBeLessThanOrEqual(after + 8_000)
      }),
    ))

  test("fails closed during a stored cooldown without calling the issuer", () =>
    live(
      Effect.gen(function* () {
        const { http, requests } = fixture()
        const value = credential({
          metadata: { rotation: { state: "cooldown", retryAt: Date.now() + 60_000 } },
        })
        const error = yield* KiloOAuth.refresh(http, value).pipe(Effect.flip)
        expect(error.message).toContain("temporarily unavailable")
        expect(requests).toEqual([])
      }),
    ))

  test("fails closed on invalid_grant", () =>
    live(
      Effect.gen(function* () {
        const { http, requests } = fixture(Response.json({ error: "invalid_grant" }, { status: 400 }))
        const error = yield* KiloOAuth.refresh(http, credential()).pipe(Effect.flip)
        expect(error.message).toContain("needs to be renewed")
        expect(requests).toHaveLength(1)
      }),
    ))
})

describe("revoke", () => {
  test("posts the refresh token to the revoke endpoint", () =>
    live(
      Effect.gen(function* () {
        const { http, requests } = fixture(new Response(null, { status: 200 }))
        yield* KiloOAuth.revoke(http, credential())
        expect(requests).toHaveLength(1)
        expect(requests[0]!.request.url).toBe(`${issuer}/revoke`)
        expect(requests[0]!.form).toMatchObject({ token: "refresh-old", client_id })
        expect(requests[0]!.redirect).toBe("manual")
      }),
    ))

  test("skips JWT-shaped and empty refresh tokens", () =>
    live(
      Effect.gen(function* () {
        const { http, requests } = fixture()
        yield* KiloOAuth.revoke(http, credential({ refresh: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature" }))
        yield* KiloOAuth.revoke(http, credential({ refresh: "" }))
        expect(requests).toEqual([])
      }),
    ))

  test("fails when revocation is not confirmed", () =>
    live(
      Effect.gen(function* () {
        const { http } = fixture(new Response(null, { status: 500 }))
        const error = yield* KiloOAuth.revoke(http, credential()).pipe(Effect.flip)
        expect(error.message).toContain("revocation was not confirmed")
      }),
    ))
})
