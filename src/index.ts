import { Plugin } from "@opencode/plugin/effect"
import { Effect } from "effect"
import { FetchHttpClient, HttpClient } from "effect/http"
import * as KiloOAuth from "./oauth.js"

const plugin = Plugin.define({
  id: "kilo-oauth",
  effect: Effect.fn(function* (ctx) {
    const http = yield* HttpClient.HttpClient.pipe(Effect.provide(FetchHttpClient.layer))
    yield* ctx.integration.transform((editor) => {
      editor.method.update({
        integrationID: KiloOAuth.integrationID,
        method: { id: KiloOAuth.browserMethodID, type: "oauth", label: "Sign in with Kilo (Browser)" },
        authorize: () => KiloOAuth.browser(http),
        refresh: (credential) => KiloOAuth.refresh(http, credential),
        revoke: (credential) => KiloOAuth.revoke(http, credential),
        label: KiloOAuth.label,
      })
      editor.method.update({
        integrationID: KiloOAuth.integrationID,
        method: { id: KiloOAuth.deviceMethodID, type: "oauth", label: "Sign in with Kilo (Device Code)" },
        authorize: () => KiloOAuth.device(http),
        refresh: (credential) => KiloOAuth.refresh(http, credential),
        revoke: (credential) => KiloOAuth.revoke(http, credential),
        label: KiloOAuth.label,
      })
    })
  }),
})

export default plugin
export { KiloOAuth }
