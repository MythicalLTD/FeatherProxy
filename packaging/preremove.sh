#!/bin/bash
set -e

# Only stop the agent when the package is removed for good. On upgrade or a
# switch between featherproxy and featherproxy-dev, preinstall of the new
# package handles it and postinstall starts it again.
case "${1:-}" in
  remove|purge)
    if systemctl is-active --quiet featherproxy.service 2>/dev/null; then
      systemctl stop featherproxy.service || true
    fi
    systemctl disable featherproxy.service >/dev/null 2>&1 || true
    ;;
esac

exit 0
