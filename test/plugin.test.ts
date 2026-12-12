import { describe, expect, test } from "bun:test"
import { Effect } from "effect"
import { Plugin, Credential } from "@opencode/plugin/effect"
import plugin from "../src/index.js"
import * as KiloOAuth from "../src/oauth.js"

interface Registration {
  readonly integrationID: string
  readonly method: { readonly id: string; readonly type: string; readonly label: string }
  readonly authorize: unknown
  readonly refresh: unknown
  readonly revoke: unknown
  readonly label: unknown
}

interface FakeEditor {
  readonly method: { readonly update: (registration: Registration) => void }
}

describe("Kilo OpenCode plugin", () => {
  test("defines a plugin with id kilo-oauth", () => {
    expect(plugin.id).toBe("kilo-oauth")
    expect(typeof plugin.effect).toBe("function")
  })

  test("registers browser and device OAuth methods on the kilo integration", async () => {
    const registrations: Registration[] = []
    const editor: FakeEditor = {
      method: {
        update: (registration) => {
          registrations.push(registration)
        },
      },
    }
    const host = {
      integration: {
        transform: (callback: (editor: FakeEditor) => void) =>
          Effect.sync(() => {
            callback(editor)
            return { dispose: Effect.void }
          }),
        reload: () => Effect.void,
      },
    } as unknown as Plugin.Context
    await Effect.runPromise(Effect.scoped(plugin.effect(host)))

    expect(registrations).toHaveLength(2)
    expect(registrations[0]).toMatchObject({
      integrationID: "kilo",
      method: { id: "kilo-browser", type: "oauth", label: "Sign in with Kilo (Browser)" },
    })
    expect(registrations[1]).toMatchObject({
      integrationID: "kilo",
      method: { id: "kilo-device", type: "oauth", label: "Sign in with Kilo (Device Code)" },
    })
    for (const registration of registrations) {
      expect(typeof registration.authorize).toBe("function")
      expect(typeof registration.refresh).toBe("function")
      expect(typeof registration.revoke).toBe("function")
      expect(typeof registration.label).toBe("function")
    }

    const label = registrations[0]!.label as (value: Credential.OAuth) => string | undefined
    const stored = Credential.OAuth.make({
      type: "oauth",
      methodID: KiloOAuth.browserMethodID,
      access: "inference",
      refresh: "refresh",
      expires: 0,
      metadata: { label: "Tester (Fixture Org)" },
    })
    expect(label(stored)).toBe("Tester (Fixture Org)")
  })
})
