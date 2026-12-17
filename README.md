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
- Sign in to the company network (default): the controller signs people in
  with an external JWT signer (Keycloak, with Google behind it), so there is
  no enrollment token and no certificate.
- List enrolled identities with connected/disconnected status.
- Connect/disconnect toggle per identity (runs/stops `ziti-edge-tunnel run`
  as an elevated background process via a native OS password prompt —
  no password is ever typed into this app's own UI). On macOS this is the
  system password dialog (`/usr/bin/osascript`), so Rosetta is not needed on
  Apple Silicon; Linux uses `pkexec` through `sudo-prompt`.
- External/OIDC identity login (`ziti-edge-tunnel ext-jwt-login`) via a
  button, for identities that require an external JWT signer.
- Tray icon showing connected/disconnected state, plus a third amber
  "status unknown" state shown when an identity's running status couldn't
  be determined (e.g. its pidfile couldn't be read), a popover window with
  the identity list, and a Logs view that tails the tunnel's stdout/stderr.
- Remove/forget an identity (deletes its local `identity.json`; does not
  call any Ziti API to unenroll).

## Automatic DNS on macOS

On macOS `ziti-edge-tunnel run` does not configure system DNS, so intercepted
hostnames would not resolve. While at least one identity is connected, the app
reads each tunnel's `tunnel_status` and keeps one `/etc/resolver/<name>` file
per intercepted hostname (`*.x.y` becomes `x.y`) pointing at the tunnel's DNS
server (`nameserver <IpInfo.DNS>`, accepted only inside `100.64.0.0/10`).

- Every managed file starts with the line `# managed by crossian-zt-client`.
  The app only ever creates, rewrites or deletes files carrying that marker;
  an existing `/etc/resolver/<name>` without it (hand-made or from another VPN)
  is left alone and logged as skipped.
- All changes of one sync are applied in a single elevated command, so you get
  one password prompt per change set and none when nothing changed.
- Managed files are removed when the last identity disconnects and when you
  quit the app (not when you choose "Quit (leave running)", so the running
  tunnels keep resolving).
- The managed names, skipped names and any DNS error are shown at the top of
  the Logs tab.
- Wildcards (`*.x.y.z`) are only mapped when the parent has at least three
  labels, so `*.com` or `*.amazonaws.com` never become resolver files. File
  names are compared case-insensitively (as macOS does): an existing file that
  differs only in case is treated as not managed.
- A change set that cannot be applied (cancelled prompt, or a file that turned
  out not to be ours) is not retried by the background poll; connecting or
  disconnecting retries it.
- On app start, if none of this app's tunnels is running, leftover managed
  files from a crash are removed (one prompt, only if any exist).
- Requirement: reading `tunnel_status -P <name>` needs access to the tunnel's
  IPC socket, so your user must be in the `ziti` group (otherwise the Logs tab
  shows a DNS error and nothing is changed).
- With two identities connected, only one tunnel interface owns `100.64.0.2`;
  names are pointed at the first tunnel's DNS server that reports them.
- Linux is unchanged.

## Prerequisites

- Node.js and npm.
- The `ziti-edge-tunnel` binary installed at a location this app can find
  (see the exact locations/instructions below) — it does not need to be on
  your `PATH`, version matching
  [ziti-tunnel-sdk-c v1.22.1](https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1)
  or later:
  - macOS: download `ziti-edge-tunnel-Darwin_arm64.zip` (Apple Silicon) or
    `ziti-edge-tunnel-Darwin_x86_64.zip` (Intel) from
    https://github.com/openziti/ziti-tunnel-sdk-c/releases/tag/v1.22.1,
    unzip it, then install it into a root-owned directory with correct
    ownership and permissions set atomically, e.g.:
    `sudo mkdir -p /usr/local/bin && sudo install -o root -g wheel -m 0755 ziti-edge-tunnel /usr/local/bin/ziti-edge-tunnel`.
    Do not use `mv` + `chmod`: `mv` preserves the original (unprivileged)
    owner even when run as root, and `/usr/local/bin` does not exist by
    default on Apple Silicon Macs, so a plain `mv` to it fails outright.
    Avoid `/opt/homebrew/bin/`: on Apple Silicon it is owned by the current
    user, not root, and this app later runs the binary as root after a
    password prompt — a user-writable install directory would let any
    same-user process swap the binary for malware and get root on the next
    Connect, so this app refuses to elevate if the binary, or any ancestor
    directory walking up from it to (but not including) the filesystem
    root, isn't owned by root and free of group/other write access.
    If `/usr/local/bin` on your Mac is itself not owned by root, or is
    group-writable (Homebrew's own `/usr/local/bin` is typically
    `drwxrwxr-x` owned by `<you>:admin` — still group-writable even after a
    bare `chown`, which this app's ownership check still refuses), you have
    two options:
    - `sudo chown root:wheel /usr/local/bin && sudo chmod 755 /usr/local/bin`
      — note this can interfere with future `brew link` operations into
      that directory, since Homebrew expects to manage it as group-writable.
    - (preferred) Install into a dedicated root-owned directory instead,
      which doesn't touch Homebrew's own directory at all:
      `sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/ziti && sudo install -o root -g wheel -m 0755 ziti-edge-tunnel /usr/local/libexec/ziti/ziti-edge-tunnel`.
      This app already looks for the binary at that path, so no `PATH`
      changes are needed.
    (The `openziti/ziti/ziti-edge-tunnel` Homebrew tap referenced by older
    docs, github.com/openziti/homebrew-ziti, no longer exists/404s — do not
    use it.)
  - Linux: download the matching release zip from the same
    v1.22.1 releases page, unzip it, then install it into
    `/usr/local/bin/` with correct ownership and permissions set
    atomically: `sudo mkdir -p /usr/local/bin && sudo install -o root -g root -m 0755 ziti-edge-tunnel /usr/local/bin/ziti-edge-tunnel`
    — the same root-owned install directory requirement as above applies.
    Do not use `mv` + `chmod`: `mv` preserves the original (unprivileged)
    owner even when run as root. The `wheel` group isn't guaranteed to
    exist on every Linux distribution, but `root` always does, so use
    `root` for the group. The `ziti-edge-tunnel`
    AUR package is a secondary/community option only — last checked it was
    at 1.18.2-1, older than v1.22.1, so prefer the release zip.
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

## Company network sign-in walkthrough

This is the default on the **Enroll** tab. It follows the same flow as the
official `czt` script: one tunnel runs for the identity, the sign-in is
requested from that tunnel, and the browser page it returns is opened for you.

Before you start:

- Stop any other tunnel on this Mac first: the old system tunnel (the launchd
  service `io.openziti.edge-tunnel`, for example
  `sudo launchctl bootout system/io.openziti.edge-tunnel`), `czt`
  (`sudo czt off`), and Ziti Desktop Edge. They all use the same address range
  (`100.64.0.0/10`), so two tunnels running at once break each other. To
  bring the launchd tunnel back afterwards:
  `sudo launchctl bootstrap system /Library/LaunchDaemons/io.openziti.edge-tunnel.plist`
  (and `sudo czt on` for `czt`).
- Your user must be in the `ziti` group (the app talks to the tunnel's control
  socket as you, not as root).

Steps:

1. Open the app, go to the **Enroll** tab (the **Company network** mode is
   selected).
2. Leave the defaults: identity name `nonprd`, controller URL
   `https://ziti.z.selless.pro:1280`, provider `keycloak`. They can be edited;
   the controller URL and provider name are validated before anything runs.
3. Click **Sign in**. Your OS asks for your administrator password once, to
   start the tunnel (`ziti-edge-tunnel run -P <name> -I <dir>`).
4. Your browser opens the sign-in page: choose Google and your crossian.com
   account. If you already had a Ziti identity, the Authentication failed page
   may show once; the app then signs in to the existing identity and opens the
   page again.
5. The app shows **Signed in.** and the identity is listed as **Connected**
   once the tunnel reports it signed in (it shows **Waiting for sign-in**
   until then). Click **Sign in** on the identity row if the browser page was
   closed too early.

After a restart, click **Connect** on the identity: the tunnel is started again
and the app asks for a new browser sign-in (`ext-jwt-login`), retrying for up to
30 seconds while the tunnel is still reading the sign-in providers from the
controller. A tunnel that is already signed in is never asked to sign in again,
because v1.22.1 drops the session when it is.

The tunnel needs an identity directory for `add`, and it writes `config.json`
and `<name>.json` there as root. That directory is therefore root-owned
(`/var/db/crossian-zt-client/<name>` on macOS, `/var/lib/crossian-zt-client/<name>`
on Linux, mode 700), created and checked (no symlinks, owned by root) by the same
elevated command that starts the tunnel; the app never reads or writes inside it
and only talks to the tunnel over its socket. Only the app's own settings file
(`crossian-company.conf`: controller URL and provider) lives in your user folder,
`company/<name>/` next to `identities/`. **Remove** on a company identity asks
for your password once to delete the root directory, and is refused while the
identity is connected.

The sign-in page is only opened when it is on the host the controller reports for
the provider (for `keycloak` the controller's `externalAuthUrl`, currently
`id.z.selless.pro`); any other host is refused.

## Known limitations / Security model

- **Company network sign-in opens only a validated URL.** The sign-in page
  address comes from the tunnel's reply to `add`/`ext-jwt-login`; the app
  accepts only a well-formed `https:` URL and opens it with Electron's
  `shell.openExternal`. The CLI's own `enroll -u` (which builds a shell command
  from the IdP's URL) is not used.
- **macOS elevation (`sudo-prompt`) same-user-to-root gap.** On macOS,
  `sudo-prompt`'s `MacCommand` writes the command it is asked to run into a
  script file inside an app bundle under `os.tmpdir()` (the user's own temp
  folder), with no explicit restrictive file mode set on that script, and
  root only executes it AFTER the password prompt is answered. That means
  a same-user process (e.g. malware already running as you) could rewrite
  that script during the several-second password-prompt window and get
  arbitrary root execution — this entirely bypasses this app's own
  binary-ownership checks (`verifyBinaryIsRootOwned`), since the script
  `sudo-prompt` manages is a different file from the `ziti-edge-tunnel`
  binary those checks cover. This is a known tradeoff of using
  `sudo-prompt` rather than a dedicated signed-helper/launchd-daemon
  elevation path, and is not fixable from this app's own code without
  replacing the elevation mechanism itself. Future work: replace
  `sudo-prompt` with a proper privileged helper tool/launchd daemon for a
  tighter security boundary.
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
  version is still within support as of any specific date. As of 2026-12-16,
  Electron 33 (the previous pin) was confirmed EOL (reached end of life
  2025-04-28, per endoflife.date); the pin was bumped to `^45.0.0`, the
  latest currently-supported major at that time. The pinned
  `electron-builder` devDependency version (`^25.0.0`) is also somewhat
  stale (newer major versions exist) but was left as-is since a current
  safe version number could not be confidently confirmed in the environment
  that made this change. No `package-lock.json`
  exists and none was generated as part of that bump (no `npm` available in
  the environment that made the change) — generating one is still
  outstanding and both the Electron and electron-builder versions plus the
  lockfile should be double-checked/regenerated with a real `npm install`
  before any build is shipped.
- The identity list is a normal window, not a frameless popover anchored
  under the tray icon. Positioning it under `tray.getBounds()` with
  hide-on-blur is a possible follow-up, deprioritized here in favor of the
  security fixes in this change.
- `build/` holds committed, in-repo assets (tray icons); only packaged
  build *output* directories (`build/out/`, `dist/`) are gitignored.
