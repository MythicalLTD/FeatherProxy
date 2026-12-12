#!/bin/bash
set -e

CONFIG="/etc/featherproxy/config.yml"
EXAMPLE="/usr/share/doc/featherproxy/config.example.yml"

case "${1:-}" in
  configure)
    ;;
  *)
    exit 0
    ;;
esac

mkdir -p /etc/featherproxy /var/lib/featherproxy
chmod 755 /etc/featherproxy
chmod 700 /var/lib/featherproxy

systemctl daemon-reload >/dev/null 2>&1 || true

if [ -f "${CONFIG}" ]; then
  systemctl enable featherproxy.service >/dev/null 2>&1 || true
  systemctl restart featherproxy.service >/dev/null 2>&1 || systemctl start featherproxy.service >/dev/null 2>&1 || true
  echo "FeatherProxy upgraded. Existing configuration preserved and service restarted."
  exit 0
fi

systemctl disable featherproxy.service >/dev/null 2>&1 || true

echo ""
echo "FeatherProxy installed."
echo ""
echo "Next steps:"
echo "  1. In FeatherPanel, open Admin > Private networks > Mesh nodes, enable"
echo "     FeatherProxy on this node and copy its configuration to ${CONFIG}"
echo "     (or start from ${EXAMPLE} and set node_id)."
echo "  2. Open UDP port 51830 between your nodes."
echo "  3. sudo systemctl enable --now featherproxy"
echo ""

exit 0
