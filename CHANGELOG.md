# Changelog

**English** · [Português](CHANGELOG.pt-BR.md)

## 0.1.1 (2026-11-29)

- **Linux package fixed.** 0.1.0 was built for the CPU of the CI machine and crashed with
  "Illegal instruction" on processors without AVX-512. The packages are now built for baseline
  x86-64 and run on any 64-bit PC.
- **Installers in English.** `install.sh` and `install.ps1` now speak English, with new option
  names: `--uninstall`, `--file`, `--from-source`, `--no-service` and `--prefix` on Linux, and
  `-Uninstall` and `-File` on Windows. The old Portuguese names still work.

## 0.1.0 (2026-11-29)

The first public version.

- **Engine (`larperd`).**
  - Registration, login and the long session with the official servers.
  - Joining, creating, leaving and managing networks: kick, admin, delete, allowlist and a
    temporary guest.
  - Public lobby search.
  - Peer tunnels over the TCP relay, direct TCP and direct UDP (ENET), with a per-channel
    writer queue.
  - The virtual interface (TAP on Linux, Wintun on Windows) with LAN game discovery.
- **Window (`larper-gui`).**
  - Networks and peers, with an Activity tab and a live network map.
  - Seven themes, light and dark, English and Portuguese.
  - Tray, Mini-HUD and keyboard shortcuts.
  - QR invites, local nicknames and favorites.
- **File transfer** between two larperRadmin users. An offer is accepted or declined, written to
  a `.part`, checked by CRC32, never overwrites anything, and a receipt goes back. Send with the
  system file picker or by dragging onto a peer.
- **Magic DNS** (`name.larper`). Linux uses systemd-resolved, with a polkit rule the installer
  or the window adds. Windows uses NRPT.
- **Public network shield**, an inbound firewall for strangers in public lobbies.
- **Optional web panel** for your phone, LAN only, with an access key.
- **Encrypted identity backup** (Argon2id + AES-256-GCM).
- **Installers.** `install.sh` installs on Linux with a systemd user service. `install.ps1`
  installs on Windows with a scheduled task. Both check the package's SHA-256.
- **Windows runs relay-only for now.** Zig 0.17's networking on Windows still fails on UDP, so
  the direct paths are off there until that's fixed.
