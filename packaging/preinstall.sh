#!/bin/bash
set -e

case "${1:-}" in
  upgrade|install)
    if systemctl is-active --quiet featherproxy.service 2>/dev/null; then
      systemctl stop featherproxy.service || true
    fi
    ;;
esac

exit 0
