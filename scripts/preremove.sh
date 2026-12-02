#!/bin/sh

# The same cleanup runs again from postrm, after package files are gone.
case "$1" in
remove|0) exec /bin/sh /usr/libexec/alpamon/remove-auth-state before-remove ;;
esac
