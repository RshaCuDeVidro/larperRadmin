#!/bin/sh
# Installs larperRadmin on Linux without Zig: downloads the ready-made package from the latest
# release.
#
#   curl -fsSL https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.sh | sh
#
# What it does:
#  - copies larperd, the window, the bundled libSDL3, the fonts and the icons to $PREFIX
#    (default /usr/local; asks for sudo when the folder isn't yours);
#  - gives larperd only the permission to create the virtual interface (CAP_NET_ADMIN);
#  - adds the menu shortcut (wofi, rofi, the KDE and GNOME menus);
#  - installs the polkit rule that lets the .larper DNS work;
#  - if this computer has no Radmin identity yet, asks for a name and registers it;
#  - creates and enables the systemd user unit, so the service starts when you log in.
#
# Options:
#   --uninstall      removes it (your identity in ~/.config/larperradmin stays)
#   --file PACKAGE   installs from a .tar.gz you already have
#   --from-source    builds from this repository (needs Zig) instead of downloading
#   --no-service     doesn't create the systemd unit (the window starts the service when it opens)
#   --prefix DIR     installs somewhere else (or PREFIX=...)
# REPO=owner/name downloads from another repository. The old Portuguese options (--remover,
# --arquivo, --do-codigo, --sem-servico, --prefixo) still work.
set -eu

REPO=${REPO:-RshaCuDeVidro/larperRadmin}
PREFIX=${PREFIX:-/usr/local}
FILE=""
FROM_SOURCE=0
NO_SERVICE=0
UNINSTALL=0
while [ $# -gt 0 ]; do
    case $1 in
        --uninstall | --remover) UNINSTALL=1 ;;
        --file | --arquivo) FILE=$2; shift ;;
        --from-source | --do-codigo) FROM_SOURCE=1 ;;
        --no-service | --sem-servico) NO_SERVICE=1 ;;
        --prefix | --prefixo) PREFIX=$2; shift ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
    shift
done

UNIT_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
UNIT=$UNIT_DIR/larperd.service
IDENTITY=${XDG_CONFIG_HOME:-$HOME/.config}/larperradmin/identidade.txt
POLKIT_RULE=/etc/polkit-1/rules.d/50-larperradmin.rules

# sudo only when the destination folder isn't writable by you.
if [ -w "$PREFIX" ] || { [ ! -e "$PREFIX" ] && [ -w "$(dirname "$PREFIX")" ]; }; then SUDO=""; else SUDO="sudo"; fi

stop_daemon() {
    systemctl --user stop larperd.service 2>/dev/null || true
    # A stray larperd (started by the window or by hand) would hold the identity and the socket.
    if pgrep -x larperd >/dev/null 2>&1; then
        echo "== stopping the running larperd"
        pkill -x larperd || true
        sleep 1
    fi
}

if [ "$UNINSTALL" = 1 ]; then
    systemctl --user disable --now larperd.service 2>/dev/null || true
    rm -f "$UNIT"
    systemctl --user daemon-reload 2>/dev/null || true
    stop_daemon
    $SUDO rm -f "$PREFIX/bin/larperd" "$PREFIX/bin/larper-gui" "$PREFIX/share/applications/larper-radmin.desktop"
    $SUDO rm -rf "$PREFIX/share/larper-radmin" "$PREFIX/lib/larper-radmin"
    for t in 16 24 32 48 64 128 256 512; do $SUDO rm -f "$PREFIX/share/icons/hicolor/${t}x$t/apps/larper-radmin.png"; done
    [ -f "$POLKIT_RULE" ] && sudo rm -f "$POLKIT_RULE"
    echo "larperRadmin removed (your identity in ${IDENTITY%/*} stays)."
    exit 0
fi

case $(uname -m) in
    x86_64 | amd64) TARGET=linux-x86_64 ;;
    *) echo "there's no package for $(uname -m) yet; use --from-source" >&2; exit 1 ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

DOWNLOADED=0
if [ -n "$FILE" ]; then
    PACKAGE=$FILE
elif [ "$FROM_SOURCE" = 1 ]; then
    ROOT=$(cd "$(dirname "$0")" && pwd)
    "$ROOT/scripts/empacotar.sh" "$TARGET" "$TMP/dist"
    PACKAGE=$TMP/dist/larperRadmin-$TARGET.tar.gz
else
    URL=https://github.com/$REPO/releases/latest/download/larperRadmin-$TARGET.tar.gz
    echo "== downloading $URL"
    PACKAGE=$TMP/package.tar.gz
    DOWNLOADED=1
    if command -v curl >/dev/null 2>&1; then
        curl -fL --progress-bar -o "$PACKAGE" "$URL"
        curl -fsSL -o "$PACKAGE.sha256" "$URL.sha256" || { echo "the package checksum is missing" >&2; exit 1; }
    else
        wget -q --show-progress -O "$PACKAGE" "$URL"
        wget -q -O "$PACKAGE.sha256" "$URL.sha256" || { echo "the package checksum is missing" >&2; exit 1; }
    fi
fi

# Checks the .sha256 before installing. For a downloaded package, a missing checksum is an error;
# for a local file, only a warning (whoever passed the file knows where it came from).
if [ -f "$PACKAGE.sha256" ]; then
    expected=$(cut -d' ' -f1 < "$PACKAGE.sha256" | head -n1 | tr 'A-F' 'a-f')
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$PACKAGE" | cut -d' ' -f1)
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$PACKAGE" | cut -d' ' -f1)
    elif command -v openssl >/dev/null 2>&1; then
        actual=$(openssl dgst -sha256 "$PACKAGE" | sed 's/.*= //')
    else
        echo "found neither sha256sum, shasum nor openssl to check the package" >&2
        exit 1
    fi
    if [ "$actual" != "$expected" ]; then
        echo "checksum mismatch: expected $expected, got $actual" >&2
        exit 1
    fi
    echo "== checksum OK"
elif [ "$DOWNLOADED" = 1 ]; then
    echo "the release didn't publish the package checksum" >&2
    exit 1
else
    echo "warning: no $PACKAGE.sha256 to check; installing the local file anyway" >&2
fi

tar -C "$TMP" -xzf "$PACKAGE"
SRC=$TMP/larperRadmin-$TARGET
[ -x "$SRC/bin/larperd" ] || { echo "odd package: bin/larperd is missing" >&2; exit 1; }

stop_daemon
echo "== copying to $PREFIX"
$SUDO install -Dm755 "$SRC/bin/larperd" "$PREFIX/bin/larperd"
$SUDO install -Dm755 "$SRC/bin/larper-gui" "$PREFIX/bin/larper-gui"
$SUDO rm -rf "$PREFIX/lib/larper-radmin" "$PREFIX/share/larper-radmin"
$SUDO mkdir -p "$PREFIX/lib" "$PREFIX/share"
$SUDO cp -r "$SRC/lib/larper-radmin" "$PREFIX/lib/larper-radmin"
$SUDO cp -r "$SRC/share/larper-radmin" "$PREFIX/share/larper-radmin"
for t in 16 24 32 48 64 128 256 512; do
    $SUDO install -Dm644 "$SRC/share/icons/hicolor/${t}x$t/apps/larper-radmin.png" "$PREFIX/share/icons/hicolor/${t}x$t/apps/larper-radmin.png"
done
# A SDL remove XDG_ACTIVATION_TOKEN ao abrir a janela e deixa um entry nulo no environ: o Zig
# estoura ao spawnar o systemctl. O KDE manda o token; tirá-lo antes do app evitar o crash.
# --new-window abre uma janela nova (o handoff de instância única não levanta a janela no Wayland).
DESKTOP=$TMP/larper-radmin.desktop
cat > "$DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=larperRadmin
GenericName=VPN
Comment=Radmin VPN client
Comment[pt_BR]=Cliente do Radmin VPN
Exec=env -u XDG_ACTIVATION_TOKEN $PREFIX/bin/larper-gui --new-window
Icon=larper-radmin
Categories=Network;
Keywords=radmin;vpn;lan;
Terminal=false
EOF
$SUDO install -Dm644 "$DESKTOP" "$PREFIX/share/applications/larper-radmin.desktop"
command -v update-desktop-database >/dev/null 2>&1 && $SUDO update-desktop-database -q "$PREFIX/share/applications" 2>/dev/null || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && $SUDO gtk-update-icon-cache -qtf "$PREFIX/share/icons/hicolor" 2>/dev/null || true

echo "== giving larperd the virtual interface permission (CAP_NET_ADMIN)"
if ! sudo setcap cap_net_admin+ep "$PREFIX/bin/larperd"; then
    echo "   that failed: larperd works without the interface, and the window offers the permission later."
fi

# The .larper DNS: systemd-resolved only lets an interface's DNS change through polkit (the
# daemon's capability isn't enough on newer versions). The rule covers only this user and only
# the larperN interfaces (the same rule as regraPolkit in src/dns.zig).
if command -v resolvectl >/dev/null 2>&1 && [ -d /etc/polkit-1 ]; then
    USER_NAME=$(id -un)
    case $USER_NAME in *[!A-Za-z0-9._-]*) USER_NAME="" ;; esac
    if [ -n "$USER_NAME" ]; then
        echo "== polkit rule for the .larper DNS ($POLKIT_RULE)"
        sudo mkdir -p /etc/polkit-1/rules.d
        sudo tee "$POLKIT_RULE" >/dev/null <<EOF
// larperRadmin: lets larperd set the .larper DNS of the larperN interfaces without a password.
polkit.addRule(function (action, subject) {
    var actions = ["org.freedesktop.resolve1.set-dns-servers", "org.freedesktop.resolve1.set-domains",
                   "org.freedesktop.resolve1.set-default-route", "org.freedesktop.resolve1.revert"];
    if (actions.indexOf(action.id) < 0 || subject.user != "$USER_NAME") return polkit.Result.NOT_HANDLED;
    var ifname = action.lookup("ifname");
    if (ifname && !/^larper[0-9]+\$/.test(ifname)) return polkit.Result.NOT_HANDLED;
    return polkit.Result.YES;
});
EOF
        sudo chmod 644 "$POLKIT_RULE"
    fi
fi

if [ ! -f "$IDENTITY" ]; then
    echo
    echo "This computer isn't registered on Radmin yet."
    printf "Name for this computer (what others will see): "
    # With `curl | sh`, standard input is the script itself: read the answer from the terminal.
    read -r NAME </dev/tty || NAME=""
    if [ -n "$NAME" ]; then
        "$PREFIX/bin/larperd" registrar --nome "$NAME"
    else
        echo "no name: register later with  larperd registrar --nome NAME"
    fi
fi

# The path on the ExecStart line: quoted, with \ and " escaped and % and $ doubled (otherwise
# systemd reads them as a specifier and a variable).
unit_path() {
    printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/%/%%/g' -e 's/\$/$$/g')"
}

if [ "$NO_SERVICE" = 0 ]; then
    echo "== systemd unit at $UNIT"
    mkdir -p "$UNIT_DIR"
    EXEC=$(unit_path "$PREFIX/bin/larperd")
    # No After=network-online.target: it's a system target and waits for nothing in a user unit.
    # The window's "encerrar" exits with 0 and doesn't restart; switching identity exits with 75
    # and asks to start again; 76 means another larperd is already running. The output goes to
    # the same larperd.log the window shows.
    cat > "$UNIT" <<EOF
[Unit]
Description=larperRadmin VPN daemon

[Service]
ExecStart=$EXEC servico
Restart=on-failure
RestartSec=2
SuccessExitStatus=75 76
RestartForceExitStatus=75
RestartPreventExitStatus=76
TimeoutStopSec=20
StandardOutput=append:%t/larperd.log
StandardError=inherit

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now larperd.service
fi

echo
echo "done. Open larperRadmin from the menu (or $PREFIX/bin/larper-gui)."
[ "$NO_SERVICE" = 0 ] && echo "The service: systemctl --user status larperd · the log: tail -f ${XDG_RUNTIME_DIR:-/tmp}/larperd.log"
exit 0
