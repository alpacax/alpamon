# openSUSE / SLES

Support is best-effort. Alpamon detects openSUSE and SLES, runs `zypper` for its own package operations, and starts cleanly, but the console still composes `yum` for some server-driven operations (see Known limitations below).

## CI coverage

CI exercises SUSE on amd64 only. It builds Alpamon from source and runs the test suite on openSUSE Leap 15.6, and it installs the released rpm with `zypper` on Leap 15.6 and 16.0, checking that the binary and the systemd unit land where the package declares them. SLES and arm64 are in the support table but never tested, so a regression on either reaches users before it reaches us.

## Why the platform reads as rhel

openSUSE and SLES report `platform=rhel` to Alpacon. Of the things the server gates on that value, rpm packaging and shadow-utils account tooling behave identically on both families; the rest do not (see Sudo and Known limitations below). The real distribution name is preserved separately in the OS information, and the agent runs `zypper` locally regardless of what it reports.

## Installation

The PackageCloud one-liner writes a yum repo file into `/etc/yum.repos.d/`, which zypper never reads, so add the repository to zypper directly:

```bash
sudo zypper addrepo -f \
  'https://packagecloud.io/alpacax/alpamon/rpm_any/rpm_any/$basearch' alpamon
sudo zypper --gpg-auto-import-keys refresh
sudo zypper install alpamon
sudo alpamon register --url https://<workspace> --token <TOKEN>
```

## Sudo

openSUSE ships its sudoers file with `Defaults targetpw` alongside `ALL ALL=(ALL) ALL`, so every user may already run any command—but only by typing root's password, not their own. Both `%wheel` lines in that file are commented out, so `wheel` membership grants nothing by itself.

Leap keeps that file at `/etc/sudoers`; Tumbleweed ships it as `/usr/etc/sudoers` and has no `/etc/sudoers` at all. Drop-ins go in the same place on both, because either file ends with `@includedir /etc/sudoers.d`. Tumbleweed keeps `environment` and `login.defs` under `/usr/etc` for the same reason, which is why the agent reads system environment variables from both `/usr/etc/environment` and `/etc/environment`, the admin copy winning.

### Alpacon accounts

Accounts Alpacon provisions get `sudo` from `alpamon-pam` (see PAM module below), not from `wheel`. The package's install script writes `/etc/sudoers.d/alpacon`, which lets `alpacon` group members pass the sudoers check and, with its `Defaults:%alpacon !targetpw` line, has them authenticate as themselves, so SUSE's `targetpw` default does not reach them. The same script adds `pam_alpamon.so` to `/etc/pam.d/sudo` and the approval plugin to `/etc/sudo.conf`, so installing the package is the whole prerequisite—Alpacon accounts need no other sudoers change.

Run `sudo` directly in the Websh shell or Alpacon command so Alpacon can approve it. A plain `su` can keep the tracked session ID. In that case, Alpacon still decides the request.

Alpamon refuses a non-root request from a recognized managed process with no matching live session, even with a host grant. On systemd hosts using cgroup v2, this includes processes that remain in a marked Websh or command cgroup after session close or agent restart. If this happens in tmux or screen, retry in a fresh Websh session or Alpacon command. See [Where to run sudo](../README.md#where-to-run-sudo).

A process outside the managed group that no longer matches a session follows the same local checks as a direct login. This can happen with `su -`.

On Leap and Tumbleweed, Alpamon refuses direct sudo requests when the package supplies the account's only possible grant. For `nsswitch.conf`, `sudo.conf` and `sudoers`, Alpamon uses the vendor copy in `/usr/etc` only when the corresponding file is absent from `/etc`. An unreadable file or unresolved group leaves the host decision in place. With `block_local_sudo` enabled, Alpamon refuses every local sudo request it receives.

On hosts that identify as SUSE through `ID` or `ID_LIKE` in `os-release`, Alpamon excludes the stock `ALL ALL=(ALL) ALL` rule as an independent grant only when the package supplies the password override and the host has one global `Defaults targetpw` line. Any other `targetpw`, `rootpw` or `runaspw` setting outside the package file leaves the local decision in place, even if it applies to a different account.

When the server creates an account for a direct global admin, it can add the account to an existing `wheel` group if **Use sudo with MFA** is off or the identity provider is not Auth0. Starting with Alpamon 2.8.8, group updates preserve `wheel` membership when the server sends a list of managed groups that excludes `wheel`. A host rule for `%wheel` then counts as a separate grant. Even a command-specific host grant leaves the broad package rule in effect. Alpacon creates accounts without a password, so a local password prompt still requires someone to set one.

Alpacon writes `(alpacon)` into the comment field of the accounts it manages, so this lists the ones still in `wheel`:

```bash
for u in $(getent group wheel | cut -d: -f4 | tr , ' '); do
  getent passwd "$u" | grep -q '(alpacon)' && echo "$u"
done
```

The comment field can be edited on the host, so treat the list as a starting point. Remove any you did not add yourself with `sudo gpasswd -d <user> wheel`.

### Local accounts in wheel (optional)

For an account you manage yourself—a break-glass admin, or the user an Ansible play connects as—a drop-in can grant `%wheel` the rule and exempt it from `targetpw`. Alpacon accounts don't need it, and installing it also puts any Alpacon account still in `wheel` under that rule, so run the check above first.

Earlier Alpacon releases wrote this same file when a host was registered through the registration wizard's **openSUSE / SLES** option, by its install script or its install commands. If `/etc/sudoers.d/alpacon-wheel` already exists and holds the two lines below, it is this drop-in. Deleting it returns `wheel` to the stock state; before you do, make sure no account you manage, such as an Ansible connecting user, relies on it.

Stage the drop-in under a name containing a dot, which sudo ignores when reading the include directory, so a typo cannot lock you out before `visudo -cf` has passed:

```bash
printf '%%wheel ALL=(ALL) ALL\nDefaults:%%wheel !targetpw\n' |
  sudo tee /etc/sudoers.d/alpacon-wheel.stage >/dev/null
sudo visudo -cf /etc/sudoers.d/alpacon-wheel.stage &&
  sudo install -m 0440 -o root -g root \
    /etc/sudoers.d/alpacon-wheel.stage /etc/sudoers.d/alpacon-wheel ||
  echo 'sudoers validation failed: drop-in not installed'
sudo rm -f /etc/sudoers.d/alpacon-wheel.stage
```

## PAM module

```bash
sudo zypper install alpamon-pam
```

Without it, Alpacon accounts fall under the stock `ALL ALL=(ALL) ALL` rule, which asks for root's password. Use 1.1.5 or later: earlier releases fail to install, break `sudo`, or leave `targetpw` in force here. The console's automatic install composes `yum` and fails on SUSE (see Known limitations), so install it with the command above.

Configuration is the same as on other distributions; see the PAM section in the main README.

## Repository scope for agent upgrades

An unscoped `zypper refresh` fails with exit 4 if any single enabled repository is unreachable. On a host with a retired third-party repository or an expired subscription, an agent upgrade would fail if it depended on a full refresh.

The agent refreshes the aliases of enabled Alpamon repositories in a separate `zypper refresh` command. It recognizes the Packagecloud paths `packagecloud.io/alpacax/alpamon/`, `packagecloud.io/alpacax/alpamon-latest/`, and `packagecloud.io/alpacax/alpamon-dev/` in the repository export. In `baseurl`, `mirrorlist`, and `metalink`, it also recognizes `packages.alpacax.com/yum/stable`, `/yum/latest`, and `/yum/dev`, including paths beneath those channels. A mirror URL uses the exact host, HTTP or HTTPS on its default port, and omits credentials.

Any alias works. The agent refreshes everything if it finds no enabled Alpamon repository. A refresh failure still stops the upgrade, because the refresh is what keeps a stale-metadata no-op from being reported as a successful upgrade. That includes every channel repository the host still has enabled: an `alpamon-dev` repository left over after moving to stable blocks the upgrade while it is down and lets the update pick its build when that is newer, so remove the repository of a channel the host no longer follows.

The update itself is never scoped with `-r`. That option loads only the named repository, so dependency resolution then fails against the distribution repositories—`zypper install -r alpamon alpamon` reports `nothing provides 'nftables'`. Because the update stays unscoped, it exits 106 whenever any repository is unreachable; that code counts as success only when alpamon's own repository was refreshed on its own moments earlier, which rules out a skipped repository hiding a missed update.

System-wide updates cannot be scoped this way—by definition they cover every repository—so the console update button still fails while a repository is unreachable.

## Zypper exit codes

Unlike `apt-get` and `yum`, zypper reserves codes above 100 for informational states, and two of them follow a successful install. The agent maps those two to success and leaves everything else a failure, so a completed update does not surface in the console as a broken command:

| Code | Meaning | Reported as |
| --- | --- | --- |
| 102 | Reboot needed after a successful install | success |
| 103 | Package manager restart needed after a successful install | success |
| 100, 101 | Patches available, none installed | failure |
| 104 | No repository carries the requested package | failure |
| 106 | A repository was skipped because it failed to refresh | success for an agent upgrade whose own repository refreshed, failure otherwise |
| 107 | Installed, but an rpm `%post` script failed | failure |

100 and 101 come from `patch-check`, which the agent never runs, so they are anomalous here rather than informational. 104 means nothing was updated. 107 matters because `%post` is what registers the systemd units and the PAM session lines, so a package that unpacked with a failed script is not a working install.

Exit 4, 6, 7, 104, and a 106 that was not tolerated get a hint appended to the command output, because zypper's own message does not name what the operator has to change. An unregistered SLES host is the common case: `zypper lr` exits 6 and `zypper update alpamon` exits 104, neither mentioning the inactive subscription behind both. Check `SUSEConnect --status` there, and confirm alpamon's repository is present with `zypper lr --uri`. Exit 7 means the libzypp lock was still held after the retries; `zypper ps` names the holder.

## Console update on Tumbleweed

Tumbleweed is a rolling release, so the console update button runs `zypper dup`, a full distribution upgrade, not the package-by-package update it runs on Leap and SLES. The vendored alpamon package is safe from being replaced by a distribution build, because `solver.dupAllowVendorChange` defaults to `false`, but `solver.dupAllowDowngrade` and `solver.dupAllowNameChange` both default to `true`, so an unattended `dup` may still downgrade or rename other packages. Leap and SLES never run `dup`: there it would advance the service pack.

## SLES 12 and Leap 42

Detection accepts them, because it prefix-matches the distribution id the way the server does. Alpamon itself is only verified on 15 and later, but the two places where those releases differ are handled, and the difference was measured on systemd 228 (Leap 42.3, the same version SLES 12 ships) and on a systemd 229 host.

The uninstall schedules the package removal through `systemd-run`, and two of its options behave differently there. `--collect` does not exist before systemd 236, so the scheduling is retried without it. The delay is passed as `--on-active=5` rather than `--timer-property=OnActiveSec=5`, because the older systemd rejects a `--timer-property` that is not accompanied by a timer option of its own; `--on-active` is accepted by every version and sets the same property. Both matter, since a scheduling failure falls back to removing the package synchronously, in the middle of the command that asked for it.

SuSEfirewall2, which those releases use instead of firewalld, is detected as an active high-level firewall (`/usr/lib/systemd/system/SuSEfirewall2.service`), which disables Alpacon firewall management the same way ufw and firewalld do. Without that detection Alpacon would write iptables rules that SuSEfirewall2 discards on its next reload.

## Known limitations

Because the host reports `rhel`, console-driven package operations that the server composes still emit `yum` commands and fail on a SUSE host: Alpacon plugin install/upgrade and the automatic `alpamon-pam` install. Install those manually with `zypper` until the server side is zypper-aware. The agent's own upgrade, uninstall, and system-update paths do use `zypper`.

Registration is not affected: the registration wizard's **openSUSE / SLES** option renders zypper commands like the ones under Installation above. On an Alpacon release that predates that option, its RHEL guide renders `yum install -y alpamon`, which fails here; use the commands under Installation instead.

## Already-registered hosts

A host that registered before openSUSE/SLES detection landed carries a wrong `platform` value on the server. That field is write-once, so the host must re-register to pick up the correct value:

```bash
sudo alpamon register --force --url https://<workspace> --token <TOKEN>
```

This is not an in-place edit of the existing record. `--force` registers a new server, then retires the previous one, so the host gets a new ID. Tags are re-sent and survive; group memberships, console-side access rules, alert-rule customizations, and audit and session history stay attached to the retired record. For one host that is a minor annoyance—for an already-registered fleet, plan it as a migration rather than a routine re-register.
