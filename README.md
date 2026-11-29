<div align="center">

<img src="assets/icon-128.png" width="96" height="96" alt="">

# larperRadmin

**A native, open-source client for the Radmin VPN network, on Linux and Windows.**

Zig 0.17 · SDL3 · Dear ImGui · [LarperKit](https://github.com/RshaCuDeVidro/LarperKit)

**English** · [Português](README.pt-BR.md) · [Website](https://rshacudevidro.github.io/larperRadmin/) · [Releases](https://github.com/RshaCuDeVidro/larperRadmin/releases) · [Changelog](CHANGELOG.md)

[![ci](https://github.com/RshaCuDeVidro/larperRadmin/actions/workflows/ci.yml/badge.svg)](https://github.com/RshaCuDeVidro/larperRadmin/actions/workflows/ci.yml)

</div>

> [!NOTE]
> Early days. larperRadmin talks to the official servers, and the core path is tested against
> them: registering a computer, joining a network, and reaching official Windows clients through
> the relay and over direct UDP, by name with the magic DNS. The Windows build compiles but
> hasn't run on a real machine yet. See [Status](#status).

![The networks screen: networks, peers with direct and relay tunnels, and the peer details](docs/images/networks-en.png)

## Why

A lot of people play LAN games over the internet with Radmin VPN, and the official client only
exists for Windows. larperRadmin speaks the same protocol, so a Linux machine sits in the same
networks as friends on the official client: same registration, same networks, same peers, same
26.x addresses. Games that look for each other on the LAN find each other.

It's two programs:

- **`larperd`**, the engine. It keeps the session with the server, joins networks, opens the
  tunnels to peers and drives the virtual network interface. It runs as a service and also has
  commands of its own.
- **`larper-gui`**, the window. It has no privileges at all: it talks to `larperd` over a local
  socket, gets the state whenever something changes and sends commands back.

## Install

The scripts download the ready-made package from the latest release (no Zig needed) and check
its SHA-256.

**Linux** (x86_64):

```sh
curl -fsSL https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.sh | sh
```

It installs to `/usr/local` (asks for sudo), gives `larperd` only the permission to create the
virtual interface, adds the menu shortcut, registers the computer if it has no identity yet,
installs the polkit rule for the `.larper` DNS and turns on the systemd user service. SDL3
comes in the package. Options: `--uninstall`, `--no-service`, `--file PACKAGE.tar.gz`,
`--from-source` (build from this repository) and `--prefix DIR`; pass them with
`curl … | sh -s -- --uninstall`.

**Windows** (PowerShell):

```powershell
irm https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.ps1 | iex
```

It asks for UAC once, installs to `C:\Program Files\larperRadmin`, adds the Start menu
shortcut, registers the computer if needed and creates the scheduled task that starts the
service as administrator at logon (Wintun needs it), without asking again. `-Uninstall`
removes it.

## Using it

```sh
larper-gui                        # the window (starts larperd by itself if it isn't running)
larperd registrar --nome MY-PC    # once per machine, if the installer didn't: creates the identity
larperd servico                   # or the engine alone, without the window
```

Everything is in the window. `larperd` also works from the command line:

| Command | What it does |
| --- | --- |
| `sonda` | only the handshake with the server, no account needed |
| `registrar --nome NAME` | registers this computer and keeps the identity |
| `conectar` | goes online and prints the networks |
| `entrar --rede NAME [--senha PASS]` | joins a network |
| `servico` | the engine for the window |
| `listar` | prints the state of the running daemon |
| `sair` / `criar` / `excluir --rede NAME` | leaves, creates or deletes a network |
| `expulsar` / `admin` / `membro --rede NAME --rid N` | kicks, makes admin, or approves / removes admin |
| `permitir --rede NAME (--nome PEER \| --rid N) [--segundos N]` | allowlist, or a temporary guest |
| `proibir` / `liberar --rede NAME ...` | removes from the allowlist / opens the network again |
| `exportar-identidade` / `importar-identidade --arquivo FILE --senha PASS` | moves the identity to another PC, encrypted |
| `testar-relay` | measures pings through the official relay with two throwaway identities |
| `verificar-atualizacao` | asks GitHub for the latest version |

The command names are in Portuguese, like the rest of the code.

## What's in it

- **Networks.** List with live presence. Join, create and leave, public and private. Manage
  your own networks from the right-click menu: kick, admin, delete, an allowlist that kicks
  whoever isn't on it, and a two-hour guest pass. Search public lobbies. QR invites. Local
  nicknames and favorites.
- **Tunnels.** Relay TCP, direct TCP and direct UDP (ENET), with the relay as fallback. Each
  peer shows its route and latency. "Reconnect" tries again, preferring a direct route.
- **LAN games.** Broadcast and multicast go through the virtual interface, so LAN discovery just
  works. Minecraft servers (Java and Bedrock) on a peer show up as a badge. DSCP marks the
  tunnel traffic as interactive on Linux.
- **File transfer** between two larperRadmin users. The receiver accepts or declines. The file
  lands in a `.part`, checked block by block and by CRC32. It gets its name only at the end,
  never overwrites anything, and a receipt goes back to the sender. Pick a file or drag it onto
  a peer.
- **Magic DNS.** `name.larper` resolves to the peer's 26.x address: on Linux through
  systemd-resolved (one-time polkit permission), on Windows through NRPT. Only names from
  private networks resolve, so a stranger in a lobby can't take your friend's name.
- **Public network shield.** An inbound firewall for peers you only share public lobbies with:
  unsolicited connections are dropped, replies and the game ports you choose go through. It
  also refuses file offers from them.
- **Window.** Seven themes in light and dark, English and Portuguese, an Activity tab with a
  live network map, tray, a Mini-HUD that stays on top while you play, and keyboard shortcuts.
  There's also an optional web panel for your phone (LAN only, with an access key) and an
  encrypted identity backup (Argon2id + AES-256-GCM).

| | |
| --- | --- |
| ![File transfer: an incoming offer, a transfer in progress and one that got no answer](docs/images/transfers-en.png) | ![Activity: the live network map and the recent events](docs/images/activity-en.png) |
| ![Joining a network by name or from the public lobbies](docs/images/join-en.png) | ![Settings: themes, language, network and security](docs/images/settings-en.png) |
| ![Light mode](docs/images/light-en.png) | ![The Glass theme](docs/images/theme-vidro.png) |

## Status

| Part | State |
| --- | --- |
| Crypto and session (RSA, SRP, CChannel) | done, tested against the official server |
| Registration and login | done, tested against the official server |
| Long session (heartbeat, reconnect, redirect) | done |
| Networks: list, change notices, join (public and private), leave, create | done (joining tested on the official server) |
| Managing networks (kick, admin, delete, allowlist, guest) | done, not yet tested on the official server |
| Peer tunnel over the TCP relay | done, tested with real peers |
| Virtual interface on Linux (TAP) | done, tested with real peers (ping through the relay) |
| Windows | builds and passes the tests on a real Windows in CI; the app itself not yet tried on a real machine. For now it runs relay-only: Zig 0.17's Windows networking still fails on UDP sends and connects, so direct paths, the magic DNS replies and the phone panel's LAN address wait for that |
| Direct UDP (ENET) | done, tested with an official Windows client (~42 ms) |
| Direct TCP and UES | done, tested in loopback; not yet with a real peer |
| LAN game discovery | done, on by default |
| Public lobby search, QR invites, identity backup | done |
| File transfer between larperRadmin users | done, tested between two nodes over a local relay |
| Magic DNS | done, tested on Linux (`ping friend.larper` to an official client) |
| Shield, web panel | done |
| Chat | out of scope: Radmin's chat format is unknown |

## How it works

The protocol is documented in [`docs/spec`](docs/spec) (in Portuguese), and the code is written
from that spec. The engine has no dependency besides the Zig standard library, and the window is
the only part that links SDL3 and LarperKit.

```text
src/
├── channel.zig, md4.zig      # CChannel: AES-256-CBC + MD4 trailer, frames
├── sh.zig, rsa.zig           # SRP-6a (SH) and the RSA bootstrap block
├── tlv.zig, controle.zig     # control messages (TLV)
├── sessao.zig, cliente.zig   # bootstrap, SH and rekey; identity, registration and login
├── anexacao.zig              # the long session: network model, heartbeat, join and leave
├── broker.zig, relay.zig     # asking for a peer connection, and the TCP relay
├── tcpdireto.zig, udp.zig, enet.zig, ues.zig   # the direct paths
├── peer.zig, malha.zig       # the peer channel, and all channels with the route of each frame
├── ethernet.zig, tap.zig     # frames, ARP, the shield and the virtual interface (TAP / Wintun)
├── transferencia.zig         # file transfer between two larperRadmin
├── dns.zig, web.zig, qos.zig # magic DNS, the phone panel and DSCP
├── ipc.zig                   # state and commands between larperd and the window
├── cofre.zig, qr.zig         # encrypted identity and the invite QR
├── larperd.zig               # the engine and its commands
└── gui/                      # the window: screens, themes, pieces, preferences, the graph
```

## Building

Zig 0.17:

```sh
zig build test --summary all    # the engine tests
zig build larperd               # the engine
zig build gui                   # the window, with SDL3 and the fonts
zig build gui -Dtarget=x86_64-windows-gnu --prefix zig-out-windows
```

On Linux, the window links the system's SDL3 (`pkg-config sdl3`); on Windows, the build downloads
it. `scripts/empacotar.sh` makes the release packages the way CI does.

### Permissions

`larperd` creates the `larperN` interface with your 26.x address:

- **Linux:** it needs `CAP_NET_ADMIN`. The installer grants it; for your own build, once after
  every build: `sudo setcap cap_net_admin+ep zig-out/bin/larperd`. The magic DNS also needs a
  polkit rule, because systemd-resolved doesn't accept the capability: the installer adds it,
  or the window does with **Settings → Magic DNS → Allow**.
- **Windows:** run `larperd` as administrator, with `wintun.dll` next to it (the build puts it
  there).

Without the permission, `larperd` still works, just without the interface: peers connect and
can ping your address, but programs on this machine don't see the network. The identity lives
in `~/.config/larperradmin/identidade.txt` (`%APPDATA%` on Windows), readable only by you.

## License

- The engine (everything outside `src/gui/`, including `larperd`) is **MIT** ([LICENSE](LICENSE)).
- The window (`src/gui/`, the `larper-gui` binary) is **GPL-3.0** ([src/gui/LICENSE](src/gui/LICENSE)),
  because it's built on LarperKit, which is GPL-3.0.
- The packages also carry Inter, JetBrains Mono and Font Awesome Free (SIL OFL), SDL3 (zlib),
  and on Windows the official signed `wintun.dll`.

larperRadmin is not affiliated with Famatech. Radmin VPN is a trademark of Famatech, and no
Famatech code or binaries are distributed here.
