# Alpamon

**Alpamon** is the open-source server agent for [Alpacon](https://alpacon.io), the AI-native PAM that governs *what* humans, AI agents, and CI/CD pipelines execute on your servers.

Installed on each managed server, Alpamon establishes an outbound-only connection to the Alpacon control plane (no inbound ports, no firewall changes) and enforces server-side decisions locally: Websh terminals, file transfers, remote command execution, and sudo verification (via the optional [alpamon-pam](https://github.com/alpacax/alpamon-pam) module). Every action runs inside a scoped work session and is recorded for audit—same shape whether the actor is human, AI agent, or CI/CD pipeline.

## Supported platforms

| Platform | Minimum version | Arch |
| --- | --- | --- |
| Linux | Ubuntu 18.04+, Debian 11+, RHEL / Rocky / AlmaLinux 8+, Oracle Linux 8+, Amazon Linux 2 / 2023, Fedora (current or previous), Raspberry Pi OS (64-bit) | amd64, arm64 |
| Linux (best-effort) | openSUSE Leap 15+, SLES 15+ | amd64, arm64 |
| macOS | 11 (Big Sur) or later | amd64, arm64 (Apple Silicon) |
| Windows | Windows 10 (1803+) / Windows 11, Windows Server 2019 or later | amd64 |

**System requirements**: 128MB RAM, 150MB free disk, outbound HTTPS to your Alpacon workspace. A server that installs the web editor needs another 900MB of free disk where Alpamon installs it. When the temporary directory is on another disk, that is 675MB for the editor and 225MB in the temporary directory. The installed editor takes about 650MB.

On Linux and macOS, the web editor runs the code-server release that Alpamon pins. A server that has only its own code-server keeps using that one. Automatic setup requires outbound HTTPS to `github.com` and `release-assets.githubusercontent.com` to download the release, and on Linux the release needs glibc 2.28 or later. When it cannot be installed or does not start, the editor uses an earlier release that Alpamon installed or a code-server already on the server, and does not start if there is neither. After a failed install, Alpamon waits 10 minutes before it tries again, as long as an earlier release works. An agent that runs as root on macOS uses only what is installed under `/opt/alpamon/code-server`. Once the pinned release has started, an agent that runs as root deletes the earlier releases it installed, unless a process still runs from them.

## Installation

All platforms share the same second step: `alpamon register` writes the config, sets up the service, and starts it. Only the first step (getting the binary onto the machine) differs.

### Linux

**Debian / Ubuntu**—see [**docs/debian.md**](docs/debian.md) for how agent upgrades scope the apt refresh to alpamon's own repository.
```bash
curl -s https://packagecloud.io/install/repositories/alpacax/alpamon/script.deb.sh?any=true | sudo bash
sudo apt-get install alpamon
sudo alpamon register --url https://<workspace> --token <TOKEN>
```

**RHEL / Rocky / AlmaLinux / Fedora**—see [**docs/rhel.md**](docs/rhel.md) for how agent upgrades keep a broken third-party repository from failing the upgrade.
```bash
curl -s https://packagecloud.io/install/repositories/alpacax/alpamon/script.rpm.sh?any=true | sudo bash
sudo yum install alpamon
sudo alpamon register --url https://<workspace> --token <TOKEN>
```

**openSUSE / SLES** (best-effort): see [**docs/opensuse.md**](docs/opensuse.md) for how sudo works there and the `yum`-only server operations that still fail here.
```bash
sudo zypper addrepo -f 'https://packagecloud.io/alpacax/alpamon/rpm_any/rpm_any/$basearch' alpamon
sudo zypper --gpg-auto-import-keys refresh && sudo zypper install alpamon
sudo alpamon register --url https://<workspace> --token <TOKEN>
```

### macOS

```bash
# Pick the right arch for your Mac: amd64 (Intel) or arm64 (Apple Silicon)
ARCH=$(uname -m | sed 's/x86_64/amd64/')
VERSION=$(curl -s https://api.github.com/repos/alpacax/alpamon/releases/latest | grep tag_name | cut -d'"' -f4)
curl -LO "https://github.com/alpacax/alpamon/releases/download/${VERSION}/alpamon-${VERSION#v}-darwin-${ARCH}.tar.gz"
tar xzf alpamon-*.tar.gz
sudo mv alpamon /usr/local/bin/
sudo alpamon register --url https://<workspace> --token <TOKEN>
```

### Windows

See [**docs/windows.md**](docs/windows.md) for the full install / upgrade / uninstall runbook, feature compatibility matrix, and troubleshooting.

Open an elevated PowerShell (Administrator), then run one of:

**Manual** — download `alpamon-X.Y.Z-windows-amd64.zip` from [Releases](https://github.com/alpacax/alpamon/releases), extract, and run:
```powershell
.\alpamon.exe register --url https://<workspace> --token <TOKEN>
```

**Automated download-then-run** — preferred for cloud-init, EC2 UserData, Packer, Azure Custom Script Extension. Keeps the installer on disk for audit and avoids executing arbitrary remote content under Administrator:
```powershell
$env:ALPAMON_URL   = "https://<workspace>"
$env:ALPAMON_TOKEN = "<TOKEN>"
$installer = Join-Path $env:TEMP 'alpamon-install.ps1'
Invoke-WebRequest -UseBasicParsing `
    -Uri 'https://raw.githubusercontent.com/alpacax/alpamon/main/scripts/install.ps1' `
    -OutFile $installer
& powershell -ExecutionPolicy Bypass -File $installer
```

The install script itself verifies the release archive's SHA-256 against the checksums file published with the release before extracting or executing anything.

A terser pipe-to-`iex` form is also supported for quick one-liners but trades auditability for brevity:
```powershell
$env:ALPAMON_URL   = "https://<workspace>"
$env:ALPAMON_TOKEN = "<TOKEN>"
iwr https://raw.githubusercontent.com/alpacax/alpamon/main/scripts/install.ps1 -UseB | iex
```

`register` copies the binary to `C:\Program Files\alpamon\`, creates the Windows Service (`StartType=Automatic (Delayed)`, Recovery Actions configured), and starts it. Re-running `register` is idempotent.

## PAM module (optional, Linux only)

The optional `alpamon-pam` package provides PAM integration for Alpacon-managed sudo authentication:
- **pam_alpamon.so**: Verifies Alpacon users during sudo authentication
- **alpacon_approval.so**: Handles sudo command approval requests

```bash
# Debian / Ubuntu
sudo apt-get install alpamon-pam
# RHEL / CentOS
sudo yum install alpamon-pam
# openSUSE / SLES (1.1.5 or later, required there; see docs/opensuse.md)
sudo zypper install alpamon-pam
```

The package's install script adds a `pam_alpamon.so` auth line to `/etc/pam.d/sudo` and `Plugin approval_plugin alpacon_approval.so` to `/etc/sudo.conf`, the plugin only where sudo is 1.9 or later. It prints a warning for any step it skips.
The alpamon service must be running with the socket at `/var/run/alpamon/auth.sock`.

### Where to run sudo

Run `sudo` directly in the Websh shell or Alpacon command so Alpacon can approve it. A plain `su` can keep the tracked session ID. In that case, Alpacon still decides the request.

If Alpamon recognizes a managed process but cannot match it to a live session, it refuses sudo even when the host would allow it. This can happen in tmux or screen. Retry in a fresh Websh session or Alpacon command.

On Linux hosts booted with systemd and using cgroup v2, Alpamon can recognize non-root processes that remain in a marked command or Websh cgroup after the session closes or Alpamon restarts. This also applies when Alpamon runs manually or under a renamed unit. A daemon you start by hand from Websh as a regular user loses sudo when the session ends if it stays in that group. Run long-lived daemons in their own systemd units.

If Alpamon cannot mark a group, it remembers the group only until it is removed or Alpamon restarts. If cgroup v2 is unavailable or tracking fails, Alpamon logs one warning per run. Commands and Websh sessions can still start.

Users can deliberately start work outside the managed cgroup. Examples include a separate scope created by `systemd-run --user --scope`, a job scheduled by `cron` or `at`, and a login shell started with `su -`. A process in tmux or screen can also lose its session association. If a process is outside the managed cgroup and Alpamon can no longer match it to a session, the host's own sudo rules apply, subject to the same local checks as a direct login.

For a direct login, Alpamon refuses sudo when it can confirm that the unmodified `/etc/sudoers.d/alpacon` rule is the account's only grant. Even a limited host grant leaves the full package rule in effect.

If Alpamon refuses sudo because you have only the package grant, retry in Websh or run an Alpacon command. The approval plugin displays a link to [Troubleshoot sudo](https://docs.alpacax.com/use/work-sessions/terminal/troubleshoot-sudo/). If PAM refuses the request first, the message depends on your installed version of `alpamon-pam`.

Alpamon checks local sudo policies on Ubuntu 22.04, 24.04 and 26.04, Fedora 45, openSUSE Leap 15.6 and Tumbleweed, and RHEL-family 9 hosts including Rocky Linux 9. It recognizes the standard authselect link for `nsswitch.conf`. For `nsswitch.conf`, `sudo.conf` and `sudoers`, it uses the vendor copy in `/usr/etc` only when the corresponding file is absent from `/etc`. Unreadable files, unresolved groups, edited package rules, custom authentication or group comparison settings and unsupported syntax leave the host's decision in place. The same applies if LDAP, systemd user records or another provider might supply grants or group memberships.

Rocky Linux 9 can enable `sssd.service` and list `sss` in the standard authselect profile before anyone configures SSSD. Neither default counts as a host grant. When `passwd`, `group`, `initgroups` or `sudoers` lists `sss`, Alpamon leaves sudo to the host if it finds an `sssd.conf` in `/etc/sssd` or `/usr/etc/sssd`, an entry in `/etc/sssd/conf.d`, or an NSS or sudo responder that accepts a connection. Alpamon also defers to the host if it cannot verify those checks. Otherwise it checks local grants. It ignores the shared SSSD cache and stale sockets that refuse connections.

An administrator whose only host grant depends on a stale SSSD cache can lose direct sudo when SSSD is unconfigured. Use a local administrator account or root to grant sudo locally or restore SSSD.

With `block_local_sudo` enabled, Alpamon refuses all local sudo requests it receives.

On PAM-only hosts, a matching `NOPASSWD` rule or a valid cached timestamp can skip authentication and send no request. Outage behavior depends on the installed PAM module and approval plugin.

## Configuration

Alpamon reads the first file it finds in this order:

- `/etc/alpamon/alpamon.conf` (Linux and macOS production)
- `%ProgramData%\alpamon\alpamon.conf` (Windows)
- `~/.alpamon.conf` (any platform, development)

`register` generates this file for you. Example:

```ini
[server]
url = https://<workspace>
id = <server-id>
key = <server-key>

[ssl]
verify = true
# ca_cert = /path/to/ca.crt

[logging]
debug = false
```

### Interface reporting

Alpamon reports two things about a machine's interfaces: which interfaces it has, and how much traffic each of them carries.

**The interface list is unchanged.** It reports the interfaces it has always reported, and an agent that upgrades takes nothing out of it.

**Traffic is reported for the interfaces that say something about the machine.** The kinds a running system creates one of per container or per connection carry no traffic samples: one half of a veth pair, a macvlan or ipvlan child, and a tun or tap device. They keep their place in the interface list; only their charts go away. A kind the kernel does not name is reported rather than left out, so bridges, bonds, VLANs, VXLANs, teams, VRF masters and Open vSwitch bridges all keep reporting traffic.

Name the ones to report anyway, by exact name or by glob:

```ini
[interface]
include_virtual = veth0, cali*
```

Two interfaces are never reported either way, and `include_virtual` cannot add them: loopback, and an interface with no hardware address such as a WireGuard, OpenVPN tun or PPP link, which the report has no way to identify.

A machine that has only interfaces of those kinds, such as one running inside a container, reports traffic for them rather than for nothing at all, and logs that it did so once per run.

To leave the same kinds out of the interface list as well:

```ini
[interface]
exclude_virtual_from_inventory = true
```

Off by default, and the one setting here whose safety depends on the server. Turn it on only against a server that keeps an interface it stops being told about; a server that deletes it deletes that interface's traffic history with it.

On Linux the kind of a link is read from sysfs. macOS and Windows expose none, so there traffic covers exactly the interfaces the interface list holds.

## Service management

### Linux (systemd)

```bash
sudo systemctl status alpamon
sudo systemctl restart alpamon
sudo journalctl -u alpamon -f
```

The unit sets `KillMode=process`, so restarting or stopping alpamon signals only the agent itself, not the whole control-group. Sessions it launched—Websh terminals and detached jobs such as `tmux`, `screen`, or `nohup`'d commands—keep running across a restart, the same way `sshd` leaves active login sessions alone. Reattach to them from a new session after the agent reconnects.

The unit also sets `RestartPreventExitStatus=78`. Alpamon exits with 78 (`EX_CONFIG`) when startup hits a condition a restart cannot clear, such as a Linux distribution it cannot classify. systemd then leaves the service in `failed` instead of restarting it, so `systemctl status alpamon` still shows the reason. Fix the underlying condition and start the service again.

### macOS (launchd)

```bash
sudo launchctl print system/com.alpacax.alpamon
sudo launchctl kickstart -k system/com.alpacax.alpamon
tail -f /var/log/alpamon/alpamon.log
```

### Windows Service

```powershell
sc.exe query alpamon
Restart-Service alpamon
Get-Content "$env:ProgramData\alpamon\log\alpamon.log" -Wait -Tail 50
```

## Upgrade

To upgrade Alpamon in place, send an upgrade command from the Alpacon console. On Windows and macOS, an upgrade without a target version downloads the release archive from `packages.alpacax.com`. The agent verifies the archive's SHA-256 checksum, validates the binary header, and swaps the running binary atomically. On Windows the running `.exe` is renamed to `alpamon.exe.old` first and cleaned up on next service start.

### Pinned upgrades

When the upgrade command names a `target_version`, the agent installs exactly that release and can undo it:

- **Verification**: on hosts that replace their own binary, the checksums file must carry a detached OpenPGP signature from a key compiled into the binary, and the archive must match both the signed checksum and the digest the console pinned, before anything on disk changes. A build without the release key bundle (the `alpamon_release_keys` build tag) refuses pinned upgrades before downloading anything, reported as the `keys_unavailable` error class; a downloaded checksums file whose signature or digest fails to verify is reported as `signature_invalid` or `digest_mismatch`. On apt, yum and zypper hosts the release is a version-pinned package install, trusted through the repository signature; a repository without that version fails the upgrade.
- **Intent marker**: before the swap the agent keeps the outgoing binary as `alpamon.rollback` beside the live one and writes `upgrade.pending` (JSON: attempt, from and to versions, deadline, guard unit) in the data directory (`/var/lib/alpamon` on Linux and macOS).
- **Restart and health check**: under systemd the restart is a transient timer, not an in-process re-exec. The new process must reconnect to the console, report status and run the target version before the deadline (the payload's `health_grace_seconds`, 5 minutes by default); otherwise it restores the previous version and restarts into it.
- **Guard**: under systemd a second transient timer, armed before the swap and firing two minutes after the deadline, restores the previous version if the marker still names that guard, which covers a build that cannot start at all. On package hosts the deadline counts from the end of the install, and a failed install that changed the package reinstalls the previous version at once.
- **Report**: the outcome goes to `POST /api/servers/agent-upgrades/report/`.

Without systemd (macOS, Windows, containers) there is no guard and the restart uses the existing mechanism: an in-process re-exec, or on Windows the service's recovery actions. The health check and self-rollback still run.

Without a `target_version` none of this applies: the upgrade takes the unpinned path described at the start of this section, unchanged.

## Development

### Build from source

```bash
git clone https://github.com/alpacax/alpamon.git
cd alpamon
go build -o alpamon ./cmd/alpamon         # native
GOOS=windows GOARCH=amd64 go build ./cmd/alpamon   # Windows cross-compile
```

The Go toolchain the `go` directive in `go.mod` names is required. `GOPATH/bin` should be on `PATH`. The generated Ent code is gitignored, so run `go generate ./pkg/db/ent` (see below) before the first build.

### Generate Ent schema code

The `go:generate` directive in `pkg/db/ent/generate.go` runs `go tool entc`, the codegen program registered as a `tool` directive in `go.mod`, with `pkg/db/ent` as the working directory. That is what makes the generator's relative schema and target paths resolve, so always run it through `go generate` as shown below rather than calling `go tool entc` from another directory. The generator drops the unused Atlas SQL dialects from the binary; do not invoke the ent CLI directly, which regenerates the migrate package and pulls them back in.

Building the codegen tool links `ariga.io/atlas`, so it stays in `go.mod` as an indirect dependency. It never reaches the binary: `cmd/alpamon` does not import it.

```bash
go generate ./pkg/db/ent
```

### Install Atlas CLI (only for new migrations)

Atlas is only needed when modifying schemas under `pkg/db/schema/`. Production deployments execute the embedded SQL files in `pkg/db/migration/` directly.

```bash
curl -sSf https://atlasgo.sh | sh
atlas migrate diff <migration_name> \
    --dir "file://pkg/db/migration" \
    --to "ent://pkg/db/schema" \
    --dev-url "sqlite://alpamon.db?mode=memory"
```

### Tests

```bash
go test ./... -p 1        # whole suite
go test -v ./pkg/updater  # one package
```

`-p 1` is required. The SQLite store and the system resource checks both break when packages run in parallel.

<!-- This testing-conventions guidance is mirrored in AGENTS.md and README.md. Edit both together. They must agree on the rules, not on the wording. -->
Assert with [testify](https://github.com/stretchr/testify): `require` when a failed check makes the rest of the test meaningless, `assert` for the checks themselves. Prefer the specific helper over a hand-rolled comparison: `require.NoError`, `assert.ErrorContains`, `assert.DirExists`. Read what a helper accepts before reaching for it, because the shorter spelling is sometimes the weaker check. `assert.NoFileExists` is the example: it treats a directory at the path, and any other `Lstat` error, as absence, so a test that must prove a path was removed asserts `os.ErrNotExist` from `os.Stat` instead. Write every new test this way. Many older tests still call `t.Errorf` and `t.Fatalf` directly; convert one while you are already editing it rather than as a separate sweep. A bare `t.Fatal` stays correct where there is no error value to assert on, such as the timeout branch of a `select`. A test that waits on a timer belongs in a `testing/synctest` bubble: inside `synctest.Test` the clock is fake and advances only once every goroutine in the bubble is blocked, so a timeout guard fires on a real block instead of on a slow runner, and a `wg.Wait` the code under test can no longer satisfy surfaces as a deadlock rather than as a package timeout. Reach for a fixed `time.Sleep` only to hold a worker so jobs overlap. A bubble does not count network, file, or process waits as blocked, so tests backed by `httptest`, a PTY, or a real socket stay on the real clock.

### Docker testing (Linux distros)

```bash
./Dockerfiles/build.sh
docker run alpamon:ubuntu-22.04

# Custom workspace
docker run \
    -e ALPACON_URL="https://<workspace>" \
    -e PLUGIN_ID="<plugin_id>" \
    -e PLUGIN_KEY="<plugin_key>" \
    alpamon:opensuse-15
```

Covered distros: Ubuntu 22.04/20.04, Debian 11, RHEL 8/9, openSUSE Leap 15. Legacy Dockerfiles for Ubuntu 18.04, Debian 10, and CentOS 7 also ship under `Dockerfiles/` for best-effort builds against EOL platforms.

### Run locally

```bash
go run ./cmd/alpamon
# or
./alpamon
```

Local config lives at `~/.alpamon.conf`; for a fresh run against a dev server:
```ini
[server]
url = http://localhost:8000
id = 7a50ea6c-2138-4d3f-9633-e50694c847c4
key = alpaca

[logging]
debug = true
```

## Further reading

- [Alpacon documentation](https://docs.alpacax.com)
- [Register a server](https://docs.alpacax.com/use/servers/register/)
- [Agent troubleshooting](https://docs.alpacax.com/reference/troubleshooting/agent-issues/)
