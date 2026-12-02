#!/bin/sh

# Both removal hooks must work independently: dpkg can run postrm after
# the binary and other package-owned files have already been removed.
case "$1" in
before-remove|remove|purge|0)
    socket=/run/alpamon/auth.sock
    marker=/var/lib/alpamon/auth-initialized
    # Refuse redirected or writable directories before opening the restart lock.
    for dir in /run/alpamon /var/lib/alpamon; do
        if [ -L "$dir" ]; then exit 1; fi
        if [ -e "$dir" ]; then
            [ -d "$dir" ] && [ "$(stat -c %u "$dir")" = 0 ] || exit 1
            mode=$(stat -c %a "$dir") || exit 1
            [ "$((0$mode & 022))" = 0 ] || exit 1
        fi
    done
    if [ -d /run/alpamon ]; then
        [ ! -L /run/alpamon/restart.lock ] || exit 1
        if [ -e /run/alpamon/restart.lock ]; then [ -f /run/alpamon/restart.lock ] || exit 1; fi
        exec 8>>/run/alpamon/restart.lock || exit 1
        flock -w 30 8 || exit 1
        rm -f /run/alpamon/restart.token || exit 1
    fi

    if [ "$1" = before-remove ] && [ -d /run/systemd/system ]; then
        for unit in alpamon-restart.timer alpamon-restart.service alpamon.service; do
            if ! systemctl stop "$unit"; then
                state=$(systemctl show -p LoadState --value "$unit") || exit 1
                [ "$state" = not-found ] || exit 1
            fi
            systemctl disable "$unit" || true
        done
        systemctl daemon-reload || true
    fi
    if [ -e "$marker" ] || [ -L "$marker" ] || [ -e "$socket" ] || [ -L "$socket" ]; then
        # Only pgrep's no-match result confirms exit. A missing tool or
        # inaccessible process table leaves the marker in place.
        if [ -e /run/alpamon.pid ]; then
            IFS= read -r agent_pid < /run/alpamon.pid || [ -n "$agent_pid" ] || exit 1
            case "$agent_pid" in *[!0-9]*|0|'') exit 1 ;; esac
            if [ -d "/proc/$agent_pid" ]; then
                echo "Agent exit is unconfirmed; stop its supervisor and retry." >&2
                exit 1
            fi
        fi
        pgrep -x alpamon >/dev/null
        if [ "$?" != 1 ]; then
            echo "Stop Alpamon and its supervisor, then retry removal." >&2
            exit 1
        fi
        if [ -e "$socket" ] || [ -L "$socket" ]; then
            # Final removal may run after the agent binary is gone. Probe the
            # actual pathname and preserve it on every result except refusal.
            python3 -I - "$socket" <<'PYTHON' || exit 1
import errno, os, socket, stat, sys
path = sys.argv[1]
original = os.lstat(path)
if not stat.S_ISSOCK(original.st_mode):
    sys.exit("Unexpected object at " + path)
with socket.socket(socket.AF_UNIX) as peer:
    peer.settimeout(1)
    if peer.connect_ex(path) != errno.ECONNREFUSED:
        sys.exit("Cannot verify stale socket at " + path)
if not os.path.samestat(original, os.lstat(path)):
    sys.exit("Socket changed during removal")
os.unlink(path)
PYTHON
        fi
        rm -f "$marker" || exit 1
    fi
    ;;
esac


FILES_TO_REMOVE="
  /etc/alpamon/alpamon.conf
  /usr/lib/tmpfiles.d/alpamon.conf
  /lib/systemd/system/alpamon.service
  /lib/systemd/system/alpamon-restart.service
  /lib/systemd/system/alpamon-restart.timer
  /var/log/alpamon/alpamon.log
  /var/lib/alpamon/alpamon.db
"

# Final removal, spelled differently by each packager:
#   dpkg: "$1" is 'purge'. Plain 'remove' and 'upgrade' keep the config.
#   rpm:  "$1" is the number of instances left, 0 on the final erase and 1 or
#         more on an upgrade. An upgrade must not touch the config, unit,
#         tmpfiles or database.
# Testing for 'purge' alone left every RHEL/SUSE host holding on to
# /etc/alpamon/alpamon.conf -- the agent's API credential -- plus the local
# database and logs after the package was erased, so a later reinstall silently
# re-adopted the credential of a server that had already been removed.
if [ "$1" = 'purge' ] || [ "$1" -eq 0 ] 2>/dev/null; then
    for file in $FILES_TO_REMOVE; do
        rm -f "$file" || true
    done

    if command -v systemctl >/dev/null; then
        systemctl daemon-reload || true
        systemctl reset-failed || true
    fi

    echo "All related configuration, service, and log files have been deleted."
fi