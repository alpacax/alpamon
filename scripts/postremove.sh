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
        # Defer disabling units until cleanup succeeds. Restart only units
        # that were active when this invocation stopped them.
        stopped_units=
        restore_units() {
            status=$?
            trap - 0 HUP INT TERM
            exec 7<&- 8>&-
            for unit in $stopped_units; do
                systemctl start "$unit" || echo "Could not restore $unit." >&2
            done
            exit "$status"
        }
        trap restore_units 0
        trap 'exit 1' HUP INT TERM
        for unit in alpamon-restart.timer alpamon-restart.service alpamon.service; do
            activity=$(systemctl show -p ActiveState "$unit") || {
                state=$(systemctl show -p LoadState "$unit") || exit 1
                [ "$state" = LoadState=not-found ] || exit 1
                continue
            }
            case "$activity" in
                ActiveState=active|ActiveState=activating|ActiveState=reloading)
                    if [ "$unit" = alpamon-restart.timer ]; then
                        substate=$(systemctl show -p SubState "$unit") || exit 1
                        if [ "$substate" = SubState=waiting ]; then
                            stopped_units="$unit $stopped_units"
                        fi
                    else
                        stopped_units="$unit $stopped_units"
                    fi ;;
                ActiveState=inactive|ActiveState=failed|ActiveState=deactivating) ;;
                *) exit 1 ;;
            esac
            if ! systemctl stop "$unit"; then
                state=$(systemctl show -p LoadState "$unit") || exit 1
                [ "$state" = LoadState=not-found ] || exit 1
            fi
        done
    fi
    if [ -d /run/alpamon ]; then
        exec 7</run/alpamon || exit 1
        if ! flock -n 7; then
            echo "Agent exit is unconfirmed; stop its supervisor and retry." >&2
            exit 1
        fi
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
            if exe=$(readlink "/proc/$agent_pid/exe"); then
                case "${exe% (deleted)}" in
                    */alpamon) echo "Agent exit is unconfirmed; stop its supervisor and retry." >&2; exit 1 ;;
                esac
            elif [ -d "/proc/$agent_pid" ]; then
                state=$(awk '$1 == "State:" { print $2 }' "/proc/$agent_pid/status") || exit 1
                [ "$state" = Z ] || exit 1
            fi
        fi
    fi
    if [ -e "$marker" ] || [ -L "$marker" ] || [ -e "$socket" ] || [ -L "$socket" ]; then
        if [ -e "$socket" ] || [ -L "$socket" ]; then
            [ -S "$socket" ] && [ ! -L "$socket" ] || exit 1
            # A listener can hold the socket without holding the directory lock.
            identity=$(stat -c '%d:%i' "$socket") || exit 1
            if [ -r /proc/net/unix ]; then
                awk -v socket="$socket" '
                    $4 == "00010000" {
                        for (i = 1; i <= 7; i++) sub(/^[^[:space:]]+[[:space:]]+/, "")
                        if ($0 == socket) exit 1
                    }
                ' /proc/net/unix || exit 1
            fi
            current=$(stat -c '%d:%i' "$socket") || exit 1
            [ "$current" = "$identity" ] && [ -S "$socket" ] && [ ! -L "$socket" ] || exit 1
            rm -f "$socket" || exit 1
        fi
        rm -f "$marker" || exit 1
    fi
    if [ "$1" = before-remove ] && [ -d /run/systemd/system ]; then
        trap - 0 HUP INT TERM
        for unit in alpamon-restart.timer alpamon-restart.service alpamon.service; do
            systemctl disable "$unit" || true
        done
        systemctl daemon-reload || true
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