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
                state=$(systemctl show -p LoadState "$unit") || exit 1
                [ "$state" = LoadState=not-found ] || exit 1
            fi
            systemctl disable "$unit" || true
        done
        systemctl daemon-reload || true
    fi
    if [ -d /run/alpamon ]; then
        exec 7</run/alpamon || exit 1
        flock -n 7 || exit 1
    fi
    # Detached FTP and tunnel workers can outlive the main process.
    if [ -d /run/systemd/system ]; then
        if main_pid=$(systemctl show -p MainPID alpamon.service) && [ -n "$main_pid" ]; then
            [ "$main_pid" = MainPID=0 ] || exit 1
        else
            # postrm may run after the unit has already been removed.
            state=$(systemctl show -p LoadState alpamon.service) || exit 1
            [ "$state" = LoadState=not-found ] || exit 1
        fi
    fi
    [ -r /proc/self/stat ] || exit 1
    if [ -e /run/alpamon.pid ]; then
        IFS= read -r agent_pid < /run/alpamon.pid || [ -n "$agent_pid" ] || exit 1
        case "$agent_pid" in *[!0-9]*|0|'') exit 1 ;; esac
        if [ -d "/proc/$agent_pid" ]; then
            echo "Agent exit is unconfirmed; stop its supervisor and retry." >&2
            exit 1
        fi
    fi
    if [ -e "$marker" ] || [ -L "$marker" ] || [ -e "$socket" ] || [ -L "$socket" ]; then
        if [ -e "$socket" ] || [ -L "$socket" ]; then
            [ -S "$socket" ] && [ ! -L "$socket" ] || exit 1
            # The agent binds an absolute pathname. Keep state if the kernel
            # still lists it (including its /var/run spelling), or the socket
            # table cannot be read. This also covers a missing PID file.
            identity=$(stat -c '%d:%i' "$socket") || exit 1
            awk -v path="$socket" -v alias="/var/run/alpamon/auth.sock" '
                $8 == path || $8 == alias { live=1 }
                END { if (live || !NR) exit 1 }
            ' /proc/net/unix || exit 1
            [ "$(stat -c '%d:%i' "$socket")" = "$identity" ] || exit 1
            rm -f "$socket" || exit 1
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