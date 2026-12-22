#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root: sudo $0" >&2
    exit 1
fi

if [[ ! -x "${REPO_DIR}/build/fpc-fprintd" ]]; then
    echo "build/fpc-fprintd not found; run 'make' first." >&2
    exit 1
fi

install -m 0755 "${REPO_DIR}/build/fpc-fprintd" /usr/local/bin/fpc-fprintd
install -m 0644 "${REPO_DIR}/udev/70-fpc-10a5-9200.rules" /etc/udev/rules.d/70-fpc-10a5-9200.rules
mkdir -p /etc/systemd/system/fprintd.service.d
install -m 0644 "${REPO_DIR}/systemd/10-fpc-fprintd.conf" /etc/systemd/system/fprintd.service.d/10-fpc-fprintd.conf

udevadm control --reload-rules
udevadm trigger --subsystem-match=usb --attr-match=idVendor=10a5 || true
systemctl daemon-reload
systemctl restart fprintd.service || true

echo "Installed fpc-fprintd as the backend for fprintd.service (net.reactivated.Fprint)."
echo "Test with:"
echo "  fprintd-list \"${SUDO_USER:-$USER}\""
echo "  fprintd-enroll"
echo "  fprintd-verify"
