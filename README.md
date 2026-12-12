# Kilo for OpenCode

Sign in to OpenCode with your [Kilo](https://kilo.ai) account. This plugin registers two OAuth methods on the `kilo` integration: a browser flow for local machines and a device-code flow for SSH and headless sessions.

## Installation

Add the plugin to the `plugins` array in `opencode.jsonc`:

```jsonc
{
  "plugins": ["@kilocode/opencode-plugin"]
}
```

Pin a version for reproducible installs:

```jsonc
{
  "plugins": ["@kilocode/opencode-plugin@0.1.0"]
}
```

## Sign in

```bash
opencode auth login kilo
```

Pick the method for your environment:

- **Sign in with Kilo (Browser)** — opens your browser and returns the code to a local loopback listener (`http://127.0.0.1:<port>/callback`). If the browser cannot reach this machine, paste the full callback URL from the address bar when OpenCode asks.
- **Sign in with Kilo (Device Code)** — shows a code to enter at `https://uts.kiloapps.io/device`. Use this over SSH or on a remote/headless host.

Both flows request the `kilo-gateway:inference` scope for the Kilo Gateway resource (`https://ai-gateway.kilo.ai`). Refresh tokens rotate automatically; OpenCode refreshes them before expiry and rewrites the stored credential.

## Sign out

```bash
opencode auth logout kilo
```

Logout revokes the refresh token at `https://uts.kiloapps.io/revoke` before removing the local credential. To withdraw consent entirely, visit [https://uts.kiloapps.io/signin/apps](https://uts.kiloapps.io/signin/apps).

## Requirements

- OpenCode `>=2.0.0` with Effect plugin support (`@opencode/plugin` `>=2.0.0`, `effect` `^4.0.0`)

## Development

```bash
bun install
bun run build
bun run typecheck
bun test
```

`src/oauth.ts` holds the UTS OAuth 2.1 implementation (loopback PKCE, device code, profile label, refresh rotation, revocation). `src/index.ts` registers it as an OpenCode Effect plugin.
