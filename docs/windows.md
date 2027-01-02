# Alpamon on Windows

This document is the canonical runbook for installing, upgrading, and
uninstalling the Alpamon agent on Windows, plus the feature
compatibility matrix versus Linux.

For Linux/macOS installation paths, see the [project README](../README.md).

## Prerequisites

- **Windows Server 2019 or later** (Server 2022 / 2025), or **Windows 10
  1803+ / Windows 11** on desktop SKUs. Windows Server 2016 and older
  are not supported; the built-in `tar.exe` and modern PowerShell
  features the installer relies on are not present there.
- **amd64 (x64)** architecture. ARM64 Windows is not built today; see
  [tracking in the release matrix](#unsupported-on-windows).
- **Administrator PowerShell.** Service registration, file placement
  under `%ProgramFiles%`, and the `alpamon.exe register` flow all
  require elevation. Non-admin sessions fail with a clear elevation
  hint, but they fail—do not try to work around it by running from
  a user-writable directory.
- **Outbound HTTPS** to:
  - your Alpacon workspace URL
  - `github.com` and `objects.githubusercontent.com` (for
    `install.ps1` downloads and self-update checks)
- **150 MB free disk**, **128 MB RAM** minimum.

## Install

Windows releases publish both a versioned `.tar.gz` archive and a
`.zip` archive, both signed on transport (Authenticode signing of the
binary itself is tracked as a follow-up; see [unsupported
features](#unsupported-on-windows)). The `.tar.gz` artifact is what
`install.ps1` and the in-agent self-updater consume; the `.zip`
artifact supports manual extract workflows and the stable-alias
download described below. There are two supported install paths.

### Option A: `install.ps1` (recommended)

`scripts/install.ps1` is designed for cloud-init, EC2 UserData, Packer,
and Azure Custom Script Extension. It verifies the SHA-256 of the
downloaded archive against the release checksums file before extracting
or executing anything.

```powershell
# Elevated PowerShell (Run as Administrator)
$env:ALPAMON_URL   = "https://<workspace>"
$env:ALPAMON_TOKEN = "<TOKEN>"
$installer = Join-Path $env:TEMP 'alpamon-install.ps1'
Invoke-WebRequest -UseBasicParsing `
    -Uri 'https://raw.githubusercontent.com/alpacax/alpamon/main/scripts/install.ps1' `
    -OutFile $installer
& powershell -ExecutionPolicy Bypass -File $installer
```

The installer will:

1. Resolve the latest release tag (or use `$env:ALPAMON_VERSION` if
   you pin one).
2. Download the `alpamon-<version>-windows-amd64.tar.gz` archive and
   the sibling `alpamon-<version>-checksums.sha256`.
3. Verify the archive SHA-256 against the checksums file; fail hard if
   they disagree.
4. Extract into a scratch directory in `$env:TEMP`.
5. Invoke `alpamon.exe register --url <workspace> --token <token>`,
   which copies the binary into `%ProgramFiles%\alpamon\alpamon.exe`
   and starts the service.
6. Delete the scratch directory on success *or* failure.

#### Re-running `install.ps1`

`install.ps1` is safe to re-run on a host that already has the
`alpamon` service installed. If the service exists, the script stops
it (and waits for the SCM to release the binary handle) before
touching `%ProgramFiles%\alpamon\alpamon.exe`, so you will not see the
`ERROR_SHARING_VIOLATION` that a naive re-run would otherwise hit.

Re-running on an **already-registered** host still fails at the
`alpamon register` step, because `register` refuses to run when
`%ProgramData%\alpamon\alpamon.conf` already exists—this matches the
Linux and macOS behavior and prevents a silent re-registration. To
upgrade an already-registered host, use `alpamon upgrade` or the
[Manual fallback](#manual-fallback) recipe below. To recover a host left
half-registered by a failed attempt, or to deliberately register it
again, see [Unregister and re-register](#unregister-and-re-register).

If the install fails after the service was stopped, the script
best-effort restarts the previously-running service before exiting
non-zero, so a transient network or checksum failure does not leave
the host with a downed agent. On Windows PowerShell 5.1 the script
forces TLS 1.2+ at the .NET `ServicePointManager` level, so stock
Server 2019 images do not need a manual TLS shim. On PowerShell 7.x
the installer relies on the .NET HttpClient defaults instead—see
[PowerShell compatibility](#powershell-compatibility) for the full
matrix.

A terser pipe-to-`iex` form is also supported; it still performs the
checksum verification inside the script, but trades local-audit
friendliness for brevity:

```powershell
$env:ALPAMON_URL   = "https://<workspace>"
$env:ALPAMON_TOKEN = "<TOKEN>"
iwr https://raw.githubusercontent.com/alpacax/alpamon/main/scripts/install.ps1 -UseB | iex
```

### PowerShell compatibility

`install.ps1` is verified against both Windows PowerShell 5.1
(`powershell.exe`, the in-box shell on Windows Server 2019/2022 and
Windows 10/11) and PowerShell 7.x (`pwsh.exe`, the cross-platform
build shipped via the Microsoft Store and `winget`).

| Shell | Invocation | TLS path |
|---|---|---|
| Windows PowerShell 5.1 | `powershell -ExecutionPolicy Bypass -File install.ps1` | `Invoke-WebRequest` routes through `[Net.ServicePointManager]`; the script forces TLS 1.2 (and TLS 1.3 when the `Tls13` enum is present, which requires .NET Framework 4.8+) before any network call |
| PowerShell 7.x | `pwsh -File install.ps1` | `Invoke-WebRequest` is reimplemented on `HttpClient`, which ignores `ServicePointManager.SecurityProtocol`; the script relies on the HttpClient/OS defaults (TLS 1.2, plus TLS 1.3 when the runtime and SChannel/OpenSSL support it—on Windows that means Server 2022 / Windows 11 or newer) |

The version check uses `$PSVersionTable.PSEdition -eq 'Desktop'` so
only Windows PowerShell (the `Desktop` edition built on .NET
Framework) takes the legacy `ServicePointManager` TLS path.
PowerShell 6.x and 7.x both report `Core` edition and use the
HttpClient-based web cmdlets, so they fall through to the HttpClient
defaults; treating either as 5.1 would emit a misleading verbose
message and a TLS assignment the HTTP stack ignores. PowerShell 4.x
and earlier are rejected by a `#requires -Version 5.1` directive at
the top of the script, which fails fast with a clear error instead
of producing a confusing mid-run cmdlet failure.

If a host running PowerShell 7.x has OS-level TLS configured below 1.2
(very old Windows 10 baselines with disabled TLS 1.2, custom Group
Policy lockdowns), `install.ps1` cannot work around it—the HttpClient
is bound by `SChannel`. Re-enable TLS 1.2 at the OS level before
running the installer; the same fix applies to every other HTTPS
client on that host.

Pass `-Verbose` to either shell to see which TLS path the installer
selected:

```powershell
& pwsh -File .\install.ps1 -Verbose
```

### Option B: manual extract + `alpamon register`

```powershell
# Elevated PowerShell (Run as Administrator)
$version = "X.Y.Z"  # tag without leading "v"

Invoke-WebRequest -UseBasicParsing `
  -Uri "https://github.com/alpacax/alpamon/releases/download/v$version/alpamon-$version-windows-amd64.zip" `
  -OutFile "$env:TEMP\alpamon.zip"

Expand-Archive -Path "$env:TEMP\alpamon.zip" -DestinationPath "$env:TEMP\alpamon-install" -Force

& "$env:TEMP\alpamon-install\alpamon.exe" register `
    --url "https://<workspace>" --token "<TOKEN>"
```

`register` refuses to run on an already-registered host: if
`%ProgramData%\alpamon\alpamon.conf` exists it exits non-zero rather
than silently re-provisioning. This matches the Linux and macOS
behavior. To upgrade an already-registered host use `alpamon upgrade`
(or the [Manual fallback](#manual-fallback) recipe below); to
re-register from scratch, first [Uninstall](#uninstall) and then run
Option A or Option B.

> The zip can be extracted anywhere—`alpamon.exe register` copies
> itself into `%ProgramFiles%\alpamon\alpamon.exe` and re-executes from
> there, so the Windows Service Manager entry always points at a
> stable install path.

#### Stable-name download URL

For provisioning flows that don't want to pin to a specific version
(image build pipelines, Ansible roles, `alpacon-server` registration
templates), every release also attaches an unversioned
`alpamon-windows-amd64.zip`:

```powershell
$stableUrl = "https://github.com/alpacax/alpamon/releases/latest/download/alpamon-windows-amd64.zip"
Invoke-WebRequest -UseBasicParsing -Uri $stableUrl -OutFile "$env:TEMP\alpamon.zip"
```

The bytes are identical to the versioned archive (same SHA-256 in the
published checksums file), so audit trails are preserved: compute the
hash of the downloaded alias and look for a matching
`alpamon-<ver>-windows-amd64.zip` line in the release's
`alpamon-<ver>-checksums.sha256`.

Notes:

- This alias is available from **alpamon v2.1.3 onward**. For older
  tags, only the versioned archive is published.
- `install.ps1` and the in-agent self-updater intentionally continue
  to resolve a specific tag and download the versioned `.tar.gz`
  (`pkg/updater/updater.go` hardcodes the `.tar.gz` suffix and
  requires an exact version to record), so they are unaffected by the
  alias.

## Paths

| Role | Location | Created by |
|---|---|---|
| Binary | `%ProgramFiles%\alpamon\alpamon.exe` | `alpamon register` (self-copy from the extract location) |
| Configuration | `%ProgramData%\alpamon\alpamon.conf` | `alpamon register` |
| Logs | `%ProgramData%\alpamon\log\alpamon.log` | agent runtime |
| Runtime state | `%ProgramData%\alpamon\run\` | agent runtime |
| Local metrics DB | `%ProgramData%\alpamon\data\` | agent runtime |
| Staged new binary (during upgrade) | `%ProgramFiles%\alpamon\alpamon.exe.new` | self-updater (renamed into place atomically) |
| Previous binary (pending deletion) | `%ProgramFiles%\alpamon\alpamon.exe.old` | self-updater (cleaned up on next start, or scheduled for reboot-time removal) |
| Rollback copy (pinned upgrade) | `%ProgramFiles%\alpamon\alpamon.exe.rollback` | pinned upgrade (removed once the new version confirms its health) |
| Upgrade intent marker | `%ProgramData%\alpamon\data\upgrade.pending` | pinned upgrade (removed once the outcome is known) |

`%ProgramFiles%` and `%ProgramData%` are read from the process
environment at runtime, so the agent tolerates non-default locations
(custom drive, localized install). When `%ProgramData%` is unset
(unusual but defensive), the agent falls back to `C:\ProgramData`.

## Service management

Alpamon runs as a Windows Service named `alpamon`, display name
`"Alpamon Agent"`, start type `Automatic (Delayed Start)`, with
recovery actions set to restart twice with a 5-second delay before
giving up. All commands below require elevated PowerShell.

```powershell
# Status
Get-Service alpamon
sc.exe query alpamon          # verbose form with last exit code

# Start / stop / restart
Start-Service alpamon
Stop-Service  alpamon
Restart-Service alpamon

# Follow the log
Get-Content "$env:ProgramData\alpamon\log\alpamon.log" -Wait -Tail 50
```

The service starts as `LocalSystem`; see [Permissions and
identity](#permissions-and-identity) for what that means for commands
sent from Alpacon.

Each command runs in a job object that is killed when the agent's
handle to it closes, so commands still running end when the agent
process exits, and a command that stops, restarts or reinstalls the
`alpamon` service ends with it.

### Permissions and identity

Alpamon cannot yet demote privileges on Windows (see [unsupported
features](#unsupported-on-windows)), so every command from the Alpacon
console executes with SYSTEM rights regardless of the requesting user.
In practice:

- **Websh works for any enabled local user**, and for `Administrator`
  even when the built-in account is OS-level disabled (the Windows
  10 / 11 default). Granting Websh to `alice` does not run commands
  as `alice`—they run as SYSTEM with `alice` as the audit label.
- **Commands run with full SYSTEM privileges**, irrespective of the
  session's displayed user. Treat any Websh-enabled local user as
  effectively SYSTEM on this host, and configure Alpacon roles and
  policies accordingly. The displayed user is not a permission
  boundary; **Alpacon RBAC is**.
- **The roster of Websh-eligible users is part of the security
  posture.** A local administrator on the host can re-enable an
  otherwise-disabled local account (such as `Guest` or
  `WDAGUtilityAccount`) and turn it into a Websh persistence
  channel. Alarm on unexpected new `login_enabled` users in the
  Alpacon audit feed.
- **`whoami` inside the session prints `nt authority\system`**, not
  the requested user. This is the current expected behavior; it will
  change when credential-based privilege demotion ships
  (`CreateProcessAsUser` with a logon token). Until then, attributing
  a SYSTEM-level action to a specific operator requires correlating
  the Alpacon console audit log (Alpacon user → target local user)
  with the host's Windows event log (SYSTEM-level execution trace);
  neither alone is sufficient.

**WebFTP file access scope.** Because every command runs as SYSTEM
(above), WebFTP can read and write any path the SYSTEM account has
access to—including system directories like `C:\Windows\System32`, the
alpamon log directory under `%ProgramData%\alpamon\`, and any user
profile on the host. There is no agent-side containment to the
requesting operator's home directory; until credential-based privilege
demotion ships, access scoping is the responsibility of **Alpacon
RBAC** and the **roster of Websh-eligible users**, not the agent.
Operators should treat WebFTP on Windows as "SYSTEM-level filesystem
access labeled with the operator's identity for audit", in the same way
Websh is treated today.

## Upgrade

To upgrade a registered host, issue an `upgrade` command from the
Alpacon console. For an upgrade without a target version, Alpamon
downloads the latest release archive from `packages.alpacax.com`,
verifies the SHA-256 checksum, swaps the running binary, and restarts
under the Service Control Manager.

Alpamon 2.14.0 and later check the installation folder before replacing the
program, whether you specify a version or request the latest release.
If the check fails, the running agent stays connected. Use the path in
the command result to [repair the installation](#repair-the-installation)
before trying again.

If Alpamon keeps its database and identity in the service's working
directory, both kinds of update leave them there. A targeted update
can create the data folder to record the update in progress. Choose
2.14.0 or later so the agent keeps using the same installation identity.

The service checks the folder again at startup. Leave `alpamon.exe.old`
in place until that check finishes. If the check fails after an update,
Alpamon restores the previous program when it can verify the copy and
complete the replacement. It records the rollback in **Windows Logs →
Application** as Alpamon event 100. Windows may show the service as
`Running` for about a minute while it waits for the restart limit to
reset. The agent reconnects when Windows starts the previous version.
If the identity files have incorrect permissions, an administrator must
[repair them](#repair-the-installation) before either version can reconnect.
If you stop the service during this wait, start it again yourself.

Check the version and connection in Alpacon even if the original update
command succeeded. A server that goes back can receive the same automatic
update again. Have a Windows administrator check the path in event 100
before the next attempt.

### Repair the installation

Use administrator PowerShell on the server or an independent management
connection. A new installation stops if Alpamon cannot verify a required
folder or file. An updated service also needs manual recovery if the
previous program is missing, fails verification or cannot be restored.
Check Alpamon event 100 for the path and the next step.

- If the event names the identity store, restore its original owner-only
  permissions. If you received the extra access and the event includes
  an `icacls.exe` command, run that command for the named entry.
- If the data folder is missing, restore the matching data and identity
  from a trusted backup. If you need a new registration instead, follow
  [Unregister and re-register](#unregister-and-re-register) with the
  workspace URL and a new token.
- If the folder must be set aside, stop the service and follow
  [Uninstall](#uninstall). Keep the renamed folder until you have
  accounted for its data. Register again with the command from Alpacon
  and check the console for the old server record.

After a repair that keeps the registration, run `Start-Service alpamon`
and confirm that the same server reconnects. If the program itself needs
replacement, use the manual steps below.

### Manual fallback

If the database is in the service's working directory, do not install a version earlier than 2.14.0 after an update.

To replace the program manually, download the archive from
[Option B](#option-b-manual-extract--alpamon-register). Verify its SHA-256
against the release checksums and extract it. Skip the registration step.
Skip the stop command if the service is already stopped.

```powershell
Stop-Service alpamon

Copy-Item -Force "$env:TEMP\alpamon-install\alpamon.exe" `
    "$env:ProgramFiles\alpamon\alpamon.exe"

Start-Service alpamon
Get-Content "$env:ProgramData\alpamon\log\alpamon.log" -Wait -Tail 50
```

Do **not** use `alpamon register` to perform an upgrade on an
already-registered machine—it refuses to run when a configuration
file already exists, to avoid silently clobbering an existing
registration.

## Unregister and re-register

If a previous `register` failed partway (or you want to register this
host again), the leftover config makes a plain re-run stop at the
`config file already exists` message. There are two supported recovery
paths; run either from **elevated** PowerShell:

```powershell
# One step: unregister, then register fresh.
& "$env:ProgramFiles\alpamon\alpamon.exe" register --force `
    --url https://<workspace> --token <token>

# Or two explicit steps:
& "$env:ProgramFiles\alpamon\alpamon.exe" unregister --yes
& "$env:ProgramFiles\alpamon\alpamon.exe" register `
    --url https://<workspace> --token <token>
```

`unregister` best-effort deletes the server record on the Alpacon
console, stops and deletes the `alpamon` service, and removes
`%ProgramData%\alpamon\alpamon.conf`. The binary and the
`%ProgramData%\alpamon\{data,log,run}` directories are left in place
(use [Uninstall](#uninstall) to remove those too). Pass `--yes` to skip
the confirmation prompt in non-interactive contexts (cloud-init, SSM).

`register --force` performs that teardown and then registers again in a
single command. It registers with the workspace **first** and only
retires the old registration after the new one succeeds, so an invalid
token or unreachable URL leaves the existing registration untouched.

Run these **on the server itself** (locally, or via RDP / cloud serial
console / SSM), not over Websh: stopping the service would end the Websh
session before the command finishes.

## Uninstall

Unregistering removes the service and the local configuration. The steps
below remove the program and rename the Alpamon folder in `%ProgramData%`.

Some installations store `alpamon.db` and the `identity` folder in the
service's working directory (`%SystemRoot%\System32`). Uninstalling leaves
both in place. When you register again, Alpamon reuses that database and
installation identity.

Run these commands one at a time in administrator PowerShell on the server.
If `alpamon-old` already exists, choose another unused name. If
`%ProgramData%\alpamon` is a file, add `--keep-config` to the first command.
If unregister already removed the service but failed to remove the
configuration, rerun that command with `--keep-config`. The rename below
preserves the file or folder for an administrator to review.

Stop if a command still fails. After unregistering, open Services and check
that the Alpamon Agent service is gone. If it remains, have a Windows
administrator remove the service before deleting the program folder. If
Windows reports a folder is in use, restart Windows and retry the command
that failed.

```powershell
& "$env:ProgramFiles\alpamon\alpamon.exe" unregister --yes
[IO.Directory]::Delete("$env:ProgramFiles\alpamon", $true)
Rename-Item -LiteralPath "$env:ProgramData\alpamon" -NewName 'alpamon-old'
```

Check that both original paths are gone. In the Alpacon console, delete the
old server if it is still listed. You can keep the renamed folder or ask
your Windows administrator to remove it later. To reinstall, run the
registration command from the console.

## Feature compatibility

Alpamon on Windows targets the same day-to-day operator workflows as
Linux: remote shell, file transfer, system metrics, and the
browser-based Websh terminal. Features that depend on Unix-specific
kernels, configuration files, or privilege models are not yet
implemented.

### Supported on Windows

| Capability | Implementation notes |
|---|---|
| Remote shell (`exec`, `shell`) | `powershell.exe -NoLogo -Command`; supports `&&`, `\|\|`, `;` operators |
| Websh (browser terminal) | ConPTY / Microsoft Pseudoconsole—see `pkg/runner/pty_windows.go` |
| File upload / download | Direct `ReadFile` / `WriteFile`, parent directories auto-created. Runs as SYSTEM; see [Permissions and identity](#permissions-and-identity) |
| System info (commit / sync) | Via `gopsutil`; users enumerated via `Get-LocalUser`, groups via `Get-LocalGroup` |
| System control | `restart`, `reboot`, `shutdown`, `upgrade`, `quit` |
| Realtime metrics | CPU, memory, disk, network (gopsutil) |
| Self-update | `MoveFileEx` for locked-binary replace; reboot-time cleanup of `.old` |
| Service lifecycle | Windows SCM integration with Stop / Shutdown / recovery actions |
| Tunnel (cli / web client types) | In-process relay dialing `127.0.0.1:<port>` directly—no daemon subprocess; see `pkg/runner/tunnel_relay_windows.go`. The target is IPv4 loopback, so a service listening on `::1` only is refused. The relay dials from the agent process, so loopback-address checks and per-process firewall rules see the agent. Services that require sign-in (WinRM, SQL Server integrated authentication) still authenticate with the credentials the client sends; see [Permissions and identity](#permissions-and-identity) |

### Unsupported on Windows

| Capability | Status |
|---|---|
| User management (`adduser` / `deluser` / `moduser`) | Intentionally not registered in `factory_windows.go`—server enforces via `NO_ADDUSER_PLATFORMS` |
| Group management (`addgroup` / `delgroup`) | Same as above |
| Windows Firewall integration | Not implemented; Linux `nftables` / `iptables` handler has no Windows equivalent today |
| Tunnel (editor client type) | Rejected at `opentunnel` validation until code-server support lands (#379) |
| Code-Server integration | Returns an explicit error on Windows |
| Privilege demotion (run-as user) | Stub: all commands execute as `LocalSystem`. No `setuid` equivalent; full fix requires `CreateProcessAsUser` |
| TTY resize via `SIGWINCH` | ConPTY has no Unix signal equivalent; the resize event is still forwarded over the wire, so terminals resize correctly |
| Authenticode signing of `alpamon.exe` | Not yet signed; SmartScreen may warn on first run. Transport-layer integrity is provided by the checksums file |
| ARM64 Windows builds | Not built today; tracking as a separate issue |
| PAM integration (`alpamon-pam` package) | Linux-only by construction (relies on PAM) |

Operators targeting Windows should not rely on the unsupported
features listed above. Commands hitting an unsupported handler surface
an explicit error in the Alpacon console rather than silently
succeeding.

## Logs

Alpamon writes to a single log file:

- **Path:** `%ProgramData%\alpamon\log\alpamon.log`
- **Retention:** no automatic rotation today. On long-running
  Windows servers the file will grow unbounded; operators who need
  rotation should configure it externally (for example with a
  scheduled task that archives and truncates on a size threshold) or
  track this limitation for the log-rotation work item.

To tail the log live:

```powershell
Get-Content "$env:ProgramData\alpamon\log\alpamon.log" -Wait -Tail 50
```

If the service cannot verify the installation folder or open the installation
identity store, check the Windows Application log for Alpamon event 100.
If another process holds the installation lock, Alpamon exits without
writing this event. Other startup failures may also have no Alpamon event.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `install.ps1 must be run from an elevated (Administrator) PowerShell` | Non-elevated session | Right-click PowerShell → Run as Administrator |
| `failed to create install directory: access is denied` during `register` | Non-elevated session (same root cause) | As above |
| `create destination` followed by `is in use` during registration | Another process has the installed executable open | If the Alpamon service is running, run `Stop-Service alpamon` in administrator PowerShell and retry. Otherwise, close the program using the file and retry. |
| `Install failed; attempting to restart previously-running alpamon service` (warning from `install.ps1`) | Download, checksum, extract, or `register` failed after the service was stopped | Read the preceding error for the root cause; the previously-running service is restarted on a best-effort basis, so the host is back in its prior state |
| `connect to service manager: access is denied` | Non-elevated session, or Group Policy blocking SCM access | Elevate; if policy-blocked, contact your domain admin |
| Service stays in `StartPending` or stops without Alpamon event 100 | The service could not finish starting | Check the Service Control Manager events in Event Viewer → Windows Logs → System. Verify the configuration and network connection. |
| Service stops or returns to the previous version with Alpamon event 100 | Startup check failed | [Repair the installation](#repair-the-installation) before trying the update again |
| `alpamon.exe.old` lingering after upgrade | Normal: deletion is scheduled for next service start | `Restart-Service alpamon` to force the cleanup |
| SmartScreen blocks the downloaded binary | No Authenticode signature on the archive yet | Unblock the specific file via `Unblock-File`, or use `install.ps1` which triggers the run outside of the zone-taint flow |
