#!/bin/sh

case "$1" in
    remove|purge|0)
    retry_status=0
    rm -f /run/alpamon-policy/local-sudo-writer-retry || retry_status=$?
    if [ -d /var/lib/alpamon ]; then
        if command -v flock >/dev/null 2>&1; then
            flock -x /var/lib/alpamon rm -f /run/alpamon-policy/local-sudo-writer-retry /var/lib/alpamon/local-sudo-writer-pending /var/lib/alpamon/local-sudo-writer /var/lib/alpamon/local-sudo-blocked || exit 1
        else
            # Without util-linux an in-flight writer can finish after cleanup.
            echo "flock unavailable; removing local sudo policy without locking." >&2
            rm -f /run/alpamon-policy/local-sudo-writer-retry /var/lib/alpamon/local-sudo-writer-pending /var/lib/alpamon/local-sudo-writer /var/lib/alpamon/local-sudo-blocked || exit 1
        fi
    elif [ "$retry_status" -ne 0 ]; then
        exit 1
    fi
    rmdir /run/alpamon-policy 2>/dev/null || true
    ;;
esac

# Removal is scoped to package paths. Operators own a database symlink's target and adjacent identity state.
FILES_TO_REMOVE="
  /etc/alpamon/alpamon.conf
  /usr/lib/tmpfiles.d/alpamon.conf
  /lib/systemd/system/alpamon.service
  /lib/systemd/system/alpamon-restart.service
  /lib/systemd/system/alpamon-restart.timer
  /var/log/alpamon/alpamon.log
  /var/lib/alpamon/plan-step-nonces.sqlite3
  /var/lib/alpamon/plan-step-nonces.sqlite3-journal
  /var/lib/alpamon/alpamon.db
  /var/lib/alpamon/alpamon.db-journal
  /var/lib/alpamon/alpamon.db-wal
  /var/lib/alpamon/alpamon.db-shm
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
    rm -rf /var/lib/alpamon/identity || true
    rm -f /var/lib/alpamon/alpamon-identity.lock || true

    if command -v systemctl >/dev/null; then
        systemctl daemon-reload || true
        systemctl reset-failed || true
    fi

    echo "All related configuration, service, and log files have been deleted."
fi
