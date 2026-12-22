# fpc1022-linux-driver

Standalone C17 userspace driver, pure-C Match-on-Host matcher, CLI tool
(`fpc-driver`), and **`net.reactivated.Fprint`-compatible D-Bus daemon
(`fpc-fprintd`)** for **Fingerprint Cards (FPC) Disum / FPC1022** USB
fingerprint sensors (`10a5:9200` and `10a5:9201`).

No OpenCV, no AUR fork, and no replacement of your distribution's `libfprint`
package required.

## Status & Tested Hardware

| Item | Details |
| --- | --- |
| Live tested | `10a5:9200`, `bcdDevice 0154`, firmware `11.26.1.54` (TIMI Mi Notebook Pro, GNOME Wayland + GDM) |
| Also matched | `10a5:9201` (protocol & `CMD_INIT` re-enumeration recovery covered by mock tests; not yet live-verified) |
| Transport | EP0 vendor control (`0x40`/`0xC0`) + EP `0x82` Bulk IN (64 B packets) |
| Security | Verified `GET_TLS_KEY` envelope (`0x0DEC0DED`, HMAC-SHA256, AES-256-CBC) + **TLS 1.2 PSK** (`PSK-AES128-CBC-SHA256` / `ECDHE-PSK-*`, 32 B `session_id`) |
| Image | `112×88`, 8-bit grayscale (`EVT_IMAGE`, 9,880 B including 24 B header) |
| Verified flows | Init/TLS handshake, live PGM capture, 5-stage enroll, verify/match, lockscreen login, suspend/resume, Polkit |

> **Scope note:** Other FPC sensors (such as Match-on-Chip `fpcmoc` models
> like `10a5:9800`, `10a5:a120`, `10a5:d205`) use a different protocol and are
> **not** supported by this driver.

## Why a standalone driver?

Upstream `libfprint` MR `!570` for FPC1022 / Disum sensors is still open, and
`libfprint` does not load external runtime driver plugins. `fpc-fprintd`
implements the standard `net.reactivated.Fprint` D-Bus interfaces directly on
top of `libfpc1022.a`, allowing your existing `fprintd` clients (`fprintd-enroll`,
`fprintd-verify`, `pam_fprintd.so`, GNOME Settings, GDM, `sudo`, and Polkit) to
work without modifying `/usr/lib/libfprint-2.so.2`.

## Dependencies

Only standard system libraries are needed (`libusb-1.0`, OpenSSL 3+, GLib/GIO,
`pkg-config`, `gcc`, `make`), plus the distro's `fprintd` package for D-Bus
policy, Polkit action definitions, and `pam_fprintd.so`.

- **Arch / Garuda / Manjaro:**
  ```bash
  sudo pacman -S --needed base-devel pkgconf libusb openssl glib2 fprintd
  ```
- **Fedora:**
  ```bash
  sudo dnf install gcc make pkgconf-pkg-config libusb1-devel openssl-devel glib2-devel fprintd fprintd-pam
  ```
- **Debian / Ubuntu:**
  ```bash
  sudo apt install build-essential pkg-config libusb-1.0-0-dev libssl-dev libglib2.0-dev fprintd libpam-fprintd
  ```

## Build & Test

```bash
make             # builds build/libfpc1022.a, build/fpc-driver, build/fpc-fprintd
make test        # runs driver + isolated GTestDBus fprintd integration tests
make test-asan   # runs both test suites with AddressSanitizer + UBSan
```

Run `make help` to see all available targets (`install`, `uninstall`,
`install-daemon`, `uninstall-daemon`, `test-driver`, `test-fprintd`, `clean`).

## System Integration (Lockscreen, `sudo`, Polkit)

### 1. Install `fpc-fprintd` as the `fprintd.service` backend

This installs `/usr/local/bin/fpc-fprintd`, the udev rule
(`udev/70-fpc-10a5-9200.rules`), and a reversible systemd drop-in at
`/etc/systemd/system/fprintd.service.d/10-fpc-fprintd.conf`, then reloads
udev/systemd and restarts `fprintd.service`:

```bash
sudo make install-daemon
```

*(Alternatively, run `sudo ./scripts/install-system.sh`. Packaging builds can
use `make DESTDIR=/path/to/pkg PREFIX=/usr install`.)*

### 2. Enroll and verify your fingerprint

```bash
fprintd-list "$USER"
fprintd-enroll
fprintd-verify
```

You can also enroll directly from **GNOME Settings → System → Users →
Fingerprint Login**. On GNOME/GDM, `/usr/lib/pam.d/gdm-fingerprint` already
enables `pam_fprintd.so`, so the lockscreen works automatically after enrolling.

### 3. Enable fingerprint for `sudo` and Polkit (GUI installs/admin prompts)

> **Important:** Keep a second root terminal open (`sudo -i`) while editing PAM
> files so you can revert immediately if needed.

Copy `/usr/lib/pam.d/polkit-1` to `/etc/pam.d/polkit-1` so package updates do
not overwrite your change:

```bash
sudo cp /usr/lib/pam.d/polkit-1 /etc/pam.d/polkit-1
```

Add `auth sufficient pam_fprintd.so` as the **first `auth` line** in both
`/etc/pam.d/sudo` and `/etc/pam.d/polkit-1` (prefer this over editing
`system-auth`, which can interfere with login keyring unlock and SSH/TTY logins):

```text
#%PAM-1.0
auth       sufficient   pam_fprintd.so
auth       include      system-auth
...
```

Test in a fresh terminal:

```bash
sudo -k && sudo echo ok
```

> **Keyring note:** Logging in from cold boot with a fingerprint does not
> automatically unlock GNOME Keyring (enter your password once per boot).
> Unlocking the lockscreen, `sudo`, and Polkit work directly with fingerprint.

### Logs & Uninstall

Watch live daemon logs:

```bash
journalctl -u fprintd -f
```

Revert `fprintd.service` back to stock `/usr/lib/fprintd`:

```bash
sudo make uninstall-daemon
```

*(Templates in `/var/lib/fpc-fprintd/` are preserved unless deleted manually.)*

## Standalone CLI (`fpc-driver`)

After installing the udev rule (or prefixing with `sudo`):

```bash
# Probe sensor, firmware version, and TLS 1.2 PSK handshake
./build/fpc-driver --debug info

# Capture a single 112x88 grayscale PGM image (optionally 2x scaled + KPI dump)
./build/fpc-driver --scale 2 --kpi capture scan.pgm

# Standalone template management (~/.local/share/fpc-driver/templates/, 0600 mode)
./build/fpc-driver enroll right_index
./build/fpc-driver verify right_index
./build/fpc-driver identify
./build/fpc-driver list
./build/fpc-driver delete right_index
```

Run `./build/fpc-driver --help` for options (`--debug`, `--timeout`, `--scale`,
`--samples`, `--threshold`, `--store`, `--kpi`).

## `fpc-fprintd` Options

```text
--debug                Enable verbose driver and D-Bus logs
--store <dir>          Template store directory (default: /var/lib/fpc-fprintd)
--threshold <n>        Match threshold (default: 10)
--timeout <ms>         Finger wait timeout (default: 0 = unlimited)
--stages <1-8>         Enrollment presses per finger (default: 5)
--session              Connect to session bus instead of system bus
```

## Architecture

| File | Responsibility |
| --- | --- |
| `include/fpc_proto.h`, `src/fpc_proto.c` | Wire constants, overflow-safe L2/L3 12 B BE streaming frame parser, `EVT_IMAGE` extractor, PGM writer |
| `include/fpc_tls.h`, `src/fpc_tls.c` | `GET_TLS_KEY` envelope verification (`0x0DEC0DED`, AAD, constant-time HMAC-SHA256, AES-256-CBC-NoPad) and OpenSSL memory-BIO TLS 1.2 PSK server (`SSL_OP_NO_TICKET`, 64 B `CMD_TLS_DATA` chunking) |
| `include/fpc_transport.h`, `src/fpc_usb.c` | `libusb-1.0` backend with continuous 64 B async Bulk IN reader, 64 KiB ring buffer, partial-on-timeout preservation, `CMD_INIT` disconnect/re-enumeration recovery, and non-opening PID probe |
| `include/fpc_driver.h`, `src/fpc_driver.c` | Session state machine (`S0 -> GET_STATE -> INIT -> GET_TLS_KEY -> TLS_INIT -> Handshake -> ARM -> FINGER_DOWN -> GET_IMG -> EVT_IMAGE -> optional KPI -> cleanup`), `OPENSSL_cleanse` on PSK |
| `include/fpc_match.h`, `src/fpc_match.c` | Pure-C Match-on-Host matcher (2× bilinear upscale, integral-image local normalization, Shi-Tomasi keypoints, rotation-invariant 128-D SIFT-lite descriptors, Lowe ratio test, rigid pairwise geometric consistency) and `0600` template store |
| `include/fpc_fprintd.h`, `src/fpc_fprintd.c`, `src/fpc_fprintd_main.c` | `net.reactivated.Fprint` (`Manager` + `Device`) D-Bus daemon with async Polkit auth, caller-disconnect auto-release, lazy USB open, and per-user `/var/lib/fpc-fprintd` storage |
| `src/main.c` | Standalone CLI front-end |
| `udev/70-fpc-10a5-9200.rules` | Non-root `uaccess` rule for `10a5:9200` and `10a5:9201` |
| `systemd/10-fpc-fprintd.conf`, `scripts/` | Reversible `fprintd.service` drop-in and install/uninstall scripts |
| `tests/test_driver.c`, `tests/test_fprintd.c` | Unit + end-to-end TLS 1.2 PSK mock sensor tests + isolated `GTestDBus` `fprintd` integration suite |

## Security & Known Limitations

- **Threshold calibration:** The default `--threshold 10` was tuned on synthetic
  rotated/shifted ridge patterns and confirmed on live presses (`inliers=27` on a
  genuine match). A formal multi-user false-accept / false-reject study has not
  been run yet — adjust `--threshold` via the systemd drop-in if needed.
- **Template storage:** Biometric feature descriptors are saved per user in
  `/var/lib/fpc-fprintd/<username>/<finger>.fpt` (`0700` dirs, `0600` root-owned
  files) using host-endian binary floats (not cross-architecture portable).
- **Single sensor / no duplicate check:** Exposes `/net/reactivated/Fprint/Device/0`
  only, does not reject enrolling the same finger under two names, and stays
  resident rather than idle-exiting.
- **Init system:** `install-daemon` targets `systemd` (the standalone CLI works
  on any Linux init system).

## Protocol References

Wire protocol behavior was cross-checked against public open-source
documentation and drivers for the FPC Disum / FPC1022 family:

- `lingdiansr/fpc-disum-driver` (`docs/CLEANROOM_SPEC.md`)
- `buffmio/libfprint-fpc1022` (`fpcmoh`)
- `gotenksIN/libfprint-fpc-disum` (`fpc1022`)
- `libfprint` upstream MR `!570`

Key-derivation protocol labels (`FPC_HMAC_KEY`, `FPC_SEALING_KEY`,
`FPC TLS Keys`) correspond to public disclosures from `vrolife/fingerprint-ocv`
and the references above.

## License

`LGPL-2.1-or-later` — see [LICENSE](LICENSE).
