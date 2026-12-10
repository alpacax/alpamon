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
  - `packages.alpacax.com` for installation and ordinary self-update
- **150 MB free disk**, **128 MB RAM** minimum.

Pinned upgrades that use GitHub Releases also require outbound HTTPS to
`github.com` and `release-assets.githubusercontent.com`. The agent uses
GitHub when a pinned request omits the artifact or checksums URL.

## Install

The package host serves Alpamon v2.11.0 and later over HTTPS. The
installer and updater use the versioned `.tar.gz` archive. For manual
installation, use the `.zip` archive.

### Option A: `install.ps1` (recommended)

Copy the install command from your Alpacon workspace and run it in
an elevated PowerShell session. The workspace command checks
`install.ps1` against a pinned SHA-256 before running it.

To download and verify the script yourself for cloud-init, EC2 UserData,
Packer, or Azure Custom Script Extension, load the [release download
commands](#verify-a-release-download) and run the following in the same
PowerShell session.

```powershell
$latest = Get-AlpamonLatestRelease
Save-AlpamonReleaseFile -Tag $latest.tag_name -FileName 'install.ps1' -ManifestHash $latest.checksums_sha256
$windowsPowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
& $windowsPowerShell -ExecutionPolicy Bypass -File .\install.ps1 -Url "https://<workspace>" -Token "<TOKEN>"
```

The installer will do the following.

1. Read the tag and checksums digest from `latest.json`. To select a
   specific release, set `-Version` or `$env:ALPAMON_VERSION`.
2. Create a work directory under `%ProgramFiles%` and verify that its
   access rules restrict it to Administrators and SYSTEM.
3. Download the release's checksums file. For the latest install,
   verify its SHA-256 against the digest from `latest.json`.
4. Download the versioned Windows archive, check its SHA-256 against
   the release checksums file, and extract it in the protected directory.
5. Stop any running Alpamon service and run `alpamon.exe register`.
   Registration copies the binary to `%ProgramFiles%\alpamon\alpamon.exe`
   and starts the service.
6. Attempt to remove the protected directory when the installer exits.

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
upgrade an already-registered host, send an upgrade command from the
Alpacon console or use the
[Manual fallback](#manual-fallback) recipe below. To recover a host left
half-registered by a failed attempt, or to deliberately register it
again, see [Unregister and re-register](#unregister-and-re-register).

The installer completes its downloads and checksum verification before
stopping the service. If registration fails after the service was
stopped, the installer attempts to restart the previously running service.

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

Load the [release download commands](#verify-a-release-download) and
choose a version. The ZIP is at
`https://packages.alpacax.com/alpamon/releases/v<version>/alpamon-<version>-windows-amd64.zip`.
The commands verify it against the release checksums file before extraction.

```powershell
$version = '2.11.0'
$archive = "alpamon-$version-windows-amd64.zip"
Save-AlpamonReleaseFile -Tag "v$version" -FileName $archive
Expand-Archive -LiteralPath $archive -DestinationPath '.\alpamon-extracted'
```

For a [manual upgrade](#manual-fallback), use `.\alpamon-extracted\alpamon.exe`
from this verified extraction as the replacement binary.

Register the extracted binary.

```powershell
& .\alpamon-extracted\alpamon.exe register `
    --url "https://<workspace>" --token "<TOKEN>"
```

`register` refuses to run on an already-registered host: if
`%ProgramData%\alpamon\alpamon.conf` exists it exits non-zero rather
than silently re-provisioning. This matches the Linux and macOS
behavior. To upgrade an already-registered host, send an upgrade command
from the Alpacon console or use the [manual fallback](#manual-fallback).
To re-register from scratch, first [uninstall](#uninstall) and then run
Option A or Option B.

`alpamon.exe register` copies itself to `%ProgramFiles%\alpamon\alpamon.exe`
and sets up the service to run from that location.

#### Stable-name download URL

Each release includes the stable filename `alpamon-windows-amd64.zip`.
Read `tag_name` from `latest.json`, then download
`releases/<tag_name>/alpamon-windows-amd64.zip`. The commands check the
release checksums file against the pointer and the ZIP against the
checksum for that filename.

```powershell
$latest = Get-AlpamonLatestRelease
Save-AlpamonReleaseFile -Tag $latest.tag_name -FileName 'alpamon-windows-amd64.zip' -ManifestHash $latest.checksums_sha256
```

### Verify a release download

Run this block once from an elevated PowerShell session in a fresh
directory writable only by Administrators and SYSTEM. Keep the same
session for the install or download recipe you choose.

```powershell
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}
$base = 'https://packages.alpacax.com/alpamon'

function Get-AlpamonLatestRelease {
    $latest = Invoke-RestMethod -Uri "$base/latest.json" -UseBasicParsing -MaximumRedirection 0
    if ($latest.tag_name -isnot [string] -or $latest.tag_name -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+\z' -or
        $latest.checksums_sha256 -isnot [string] -or $latest.checksums_sha256 -notmatch '\A[0-9a-fA-F]{64}\z') {
        throw 'Invalid Alpamon release pointer.'
    }
    $latest
}

function Save-AlpamonReleaseFile([string]$Tag, [string]$FileName, [string]$ManifestHash) {
    $release = "$base/releases/$Tag"
    $version = $Tag.Substring(1)
    $checksums = "alpamon-$version-checksums.sha256"
    Invoke-WebRequest -Uri "$release/$checksums" -UseBasicParsing -MaximumRedirection 0 -OutFile $checksums
    if ($ManifestHash -and (Get-FileHash -Algorithm SHA256 -LiteralPath $checksums).Hash -ne $ManifestHash) {
        throw "SHA-256 mismatch for $checksums."
    }

    $pattern = '\A([a-fA-F0-9]{64}) [ *]' + [regex]::Escape($FileName) + '\z'
    $entries = @(Select-String -LiteralPath $checksums -CaseSensitive -Pattern $pattern)
    if ($entries.Count -ne 1) { throw "Expected one checksum for $FileName." }
    Invoke-WebRequest -Uri "$release/$FileName" -UseBasicParsing -MaximumRedirection 0 -OutFile $FileName
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $FileName).Hash -ne $entries[0].Matches[0].Groups[1].Value) {
        throw "SHA-256 mismatch for $FileName."
    }
}
```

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

The agent ships with a self-updater that handles the normal case:

- **From the Alpacon console**: issue an `upgrade` command. The
  agent downloads the latest release archive from GitHub, verifies the
  SHA-256 checksum, swaps the running binary, and restarts itself
  under the Service Control Manager.
- **Local CLI**: running `alpamon upgrade` (or re-running
  `install.ps1` with a newer `$env:ALPAMON_VERSION`) triggers the same
  flow.

Because Windows holds the running `.exe` locked, the updater renames
the current binary to `alpamon.exe.old` via `MoveFileEx`, writes the
new binary, and then schedules the `.old` file for deletion on the
next service start. If you see an `alpamon.exe.old` after an upgrade,
leave it—the next service start cleans it up automatically.

### Manual fallback

If the self-update path fails (for example, outbound access to
`github.com` is blocked at upgrade time):

```powershell
Stop-Service alpamon

# Download + verify the new archive as in "Option B" above.
# Then overwrite the installed binary in place:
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
    --url "https://<workspace>" --token "<token>"

# Or two explicit steps:
& "$env:ProgramFiles\alpamon\alpamon.exe" unregister --yes
& "$env:ProgramFiles\alpamon\alpamon.exe" register `
    --url "https://<workspace>" --token "<token>"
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

There is no dedicated uninstaller; the footprint is small and cleanup
is three commands. Run from elevated PowerShell:

```powershell
Stop-Service alpamon -ErrorAction SilentlyContinue
sc.exe delete alpamon

Remove-Item -Recurse -Force "$env:ProgramFiles\alpamon"  -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force "$env:ProgramData\alpamon"   -ErrorAction SilentlyContinue
```

Order matters: stop the service and unregister it from the SCM *before*
deleting the binary. Otherwise `Remove-Item` will fail with a sharing
violation because `alpamon.exe` is held open by the still-running
service.

The commands above leave the server record on the Alpacon side. To drop
it as part of teardown, run `alpamon unregister` **first** (it deletes
the remote record and the service), then `Remove-Item` the directories
above. Otherwise delete the server from the Alpacon console separately.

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

The Windows Event Log is **not** currently a sink—failures that
happen before the log file is open (for example, missing config file)
are reported to stdout and, under SCM, mirrored to the service
recovery log.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `install.ps1 must be run from an elevated (Administrator) PowerShell` | Non-elevated session | Right-click PowerShell → Run as Administrator |
| `failed to create install directory: access is denied` during `register` | Non-elevated session (same root cause) | As above |
| `failed to create destination ... the process cannot access the file because it is being used by another process` | Existing `alpamon` service still holds the binary open (only seen when running `alpamon register` directly, not via `install.ps1`) | `Stop-Service alpamon` before rerunning, or use `install.ps1` which stops the service automatically |
| `Install failed; attempting to restart previously-running alpamon service` (warning from `install.ps1`) | The installer failed while stopping the service or registering Alpamon | Read the preceding error for the cause and verify whether the service restarted |
| `connect to service manager: access is denied` | Non-elevated session, or Group Policy blocking SCM access | Elevate; if policy-blocked, contact your domain admin |
| Service enters `StartPending` and never reaches `Running` | Bad config file, missing network, or dispatcher panic at startup | Inspect `%ProgramData%\alpamon\log\alpamon.log`; the crash reason is logged before SCM times the service out |
| `alpamon.exe.old` lingering after upgrade | Normal: deletion is scheduled for next service start | `Restart-Service alpamon` to force the cleanup |
| SmartScreen blocks the downloaded binary | No Authenticode signature on the archive yet | Unblock the specific file via `Unblock-File`, or use `install.ps1` which triggers the run outside of the zone-taint flow |
