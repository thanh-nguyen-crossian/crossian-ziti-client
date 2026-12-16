# Crossian Zero Trust Client

A lightweight, cross-platform (macOS + Linux) tray/menu-bar GUI for the
[OpenZiti](https://openziti.io/) `ziti-edge-tunnel` CLI (built from
[openziti/ziti-tunnel-sdk-c](https://github.com/openziti/ziti-tunnel-sdk-c)).

## Why this exists

Our org's Zero Trust network is built on OpenZiti. The official GUI client,
"Ziti Desktop Edge for macOS", is only distributed through the Mac App Store,
which requires an Apple ID tied to a device/App Store account. A number of
org members are on company Macs without an Apple ID (shared/reused phone
numbers make Apple ID sign-up impractical for them), so they cannot install
it. Other org members run Linux, where no official OpenZiti GUI exists at
all — only the `ziti-edge-tunnel` command-line binary.

This app wraps the already open-source `ziti-edge-tunnel` CLI as a
background process and gives those users the same core flow as Ziti Desktop
Edge (enroll an identity, see its status, connect/disconnect, view logs)
without needing an Apple ID or raw CLI commands.

This app does not vendor or reimplement any OpenZiti code. It only shells
out to the `ziti-edge-tunnel` binary that you install separately.

## Features (v1)

- Enroll a new identity from a `.jwt` enrollment token file or pasted token text.
- List enrolled identities with connected/disconnected status.
- Connect/disconnect toggle per identity (runs/stops `ziti-edge-tunnel run`
  as an elevated background process via a native OS password prompt —
  no password is ever typed into this app's own UI).
- External/OIDC identity login (`ziti-edge-tunnel ext-jwt-login`) via a
  button, for identities that require an external JWT signer.
- Tray icon showing connected/disconnected state, a popover window with the
  identity list, and a Logs view that tails the tunnel's stdout/stderr.
- Remove/forget an identity (deletes its local `identity.json`; does not
  call any Ziti API to unenroll).

## Prerequisites

- Node.js and npm.
- The `ziti-edge-tunnel` binary installed and on your `PATH`, version
  matching [ziti-tunnel-sdk-c v1.22.1](https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1)
  or later:
  - macOS: download `ziti-edge-tunnel-Darwin_arm64.zip` (Apple Silicon) or
    `ziti-edge-tunnel-Darwin_x86_64.zip` (Intel) from
    https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1,
    unzip it, then move the binary to `/opt/homebrew/bin/` or
    `/usr/local/bin/` and `chmod +x` it.
    (The `openziti/ziti/ziti-edge-tunnel` Homebrew tap referenced by older
    docs, github.com/openziti/homebrew-ziti, no longer exists/404s — do not
    use it.)
  - Linux: download the matching release zip from the same
    v1.22.1 releases page, unzip it, then move the binary to
    `/usr/local/bin/` and `chmod +x` it. The `ziti-edge-tunnel` AUR package
    is a secondary/community option only — last checked it was at
    1.18.2-1, older than v1.22.1, so prefer the release zip.
- If the binary is missing, the app detects this at startup and shows the
  install instructions above instead of crashing.

## Build instructions

```sh
npm install
npm start          # run the app in development
npm run dist        # build installers with electron-builder
```

`electron-builder` is configured for:

- macOS: `.dmg` and `.zip` (unsigned — there is no Apple Developer certificate).
- Linux: `AppImage` and `.deb`.

## Enrollment walkthrough

1. Get a `.jwt` enrollment token from your Ziti network admin.
2. Open the app, go to the **Enroll** tab.
3. Enter a name for the identity.
4. Either click **Browse...** to pick the `.jwt` file, or paste the token
   text directly.
5. Click **Enroll**. The resulting `identity.json` is stored under:
   - macOS: `~/Library/Application Support/crossian-zt-client/identities/`
   - Linux: `~/.config/crossian-zt-client/identities/`
6. Go to the **Identities** tab and click **Connect**. Your OS will prompt
   for your administrator password (via a native system dialog, not this
   app) because `ziti-edge-tunnel run` needs elevated privileges to manage
   the tunnel.
7. If the identity requires an external JWT signer, click **Ext JWT Login**
   on that identity's row.
8. Use the **Logs** tab to tail the tunnel's output for that identity.

## Known limitations

- The macOS build is unsigned (no Apple Developer certificate). On first
  launch, Gatekeeper will block it. On macOS 15+, right-click > Open no
  longer bypasses this. Instead go to System Settings > Privacy & Security,
  scroll down to the blocked-app notice, and click **Open Anyway**. As a
  terminal alternative, you can clear the quarantine attribute yourself:
  `xattr -dr com.apple.quarantine "/Applications/Crossian Zero Trust Client.app"`.
- No telemetry, no analytics, no auto-update.
- Identity files and `*.jwt` tokens are never committed to this repository
  (see `.gitignore`).
- The pinned Electron devDependency version should be checked against
  Electron's official support schedule (https://www.electronjs.org/docs/latest/tutorial/electron-timelines)
  before shipping a release; this repo does not assert that the pinned
  version is still within support as of any specific date.
- The identity list is a normal window, not a frameless popover anchored
  under the tray icon. Positioning it under `tray.getBounds()` with
  hide-on-blur is a possible follow-up, deprioritized here in favor of the
  security fixes in this change.
- `build/` holds committed, in-repo assets (tray icons); only packaged
  build *output* directories (`build/out/`, `dist/`) are gitignored.
