#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root: sudo $0" >&2
    exit 1
fi

systemctl stop fprintd.service || true
rm -f /etc/systemd/system/fprintd.service.d/10-fpc-fprintd.conf
rmdir /etc/systemd/system/fprintd.service.d 2>/dev/null || true
rm -f /usr/local/bin/fpc-fprintd
rm -f /etc/udev/rules.d/70-fpc-10a5-9200.rules

udevadm control --reload-rules
systemctl daemon-reload

echo "Reverted fprintd.service back to stock /usr/lib/fprintd."
echo "Note: templates in /var/lib/fpc-fprintd/ were preserved (remove manually if desired)."
