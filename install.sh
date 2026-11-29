#!/bin/sh
# Instala o larperRadmin no Linux, sem precisar do Zig: baixa o pacote pronto do último release.
#
#   curl -fsSL https://raw.githubusercontent.com/RshaCuDeVidro/larperRadmin/main/install.sh | sh
#
# O que faz:
#  - copia o larperd, a janela, a libSDL3 que vem junto, as fontes e os ícones para $PREFIX
#    (padrão /usr/local; pede o sudo quando a pasta não é sua);
#  - dá ao larperd só a permissão de criar a interface virtual (CAP_NET_ADMIN);
#  - põe o atalho no menu (wofi, rofi, o menu do KDE e do GNOME);
#  - se este computador ainda não tem identidade no Radmin, pergunta o nome e registra;
#  - cria e liga a unidade de usuário do systemd: o serviço sobe sozinho quando você entra.
#
# Opções:
#   --remover         desinstala (a identidade em ~/.config/larperradmin fica)
#   --arquivo PACOTE  instala de um .tar.gz que você já tem
#   --do-codigo       compila deste repositório (precisa do Zig) em vez de baixar
#   --sem-servico     não cria a unidade do systemd (a janela sobe o serviço quando abre)
#   --prefixo PASTA   instala em outra pasta (ou PREFIX=...)
# REPO=dono/nome troca o repositório de onde baixar.
set -eu

REPO=${REPO:-RshaCuDeVidro/larperRadmin}
PREFIX=${PREFIX:-/usr/local}
ARQUIVO=""
DO_CODIGO=0
SEM_SERVICO=0
REMOVER=0
while [ $# -gt 0 ]; do
    case $1 in
        --remover) REMOVER=1 ;;
        --arquivo) ARQUIVO=$2; shift ;;
        --do-codigo) DO_CODIGO=1 ;;
        --sem-servico) SEM_SERVICO=1 ;;
        --prefixo) PREFIX=$2; shift ;;
        *) echo "opção desconhecida: $1" >&2; exit 1 ;;
    esac
    shift
done

UNIDADE_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
UNIDADE=$UNIDADE_DIR/larperd.service
IDENTIDADE=${XDG_CONFIG_HOME:-$HOME/.config}/larperradmin/identidade.txt

# sudo só quando a pasta de destino não é gravável por você.
if [ -w "$PREFIX" ] || { [ ! -e "$PREFIX" ] && [ -w "$(dirname "$PREFIX")" ]; }; then SUDO=""; else SUDO="sudo"; fi

parar() {
    systemctl --user stop larperd.service 2>/dev/null || true
    # Um larperd solto (subido pela janela ou à mão) seguraria a identidade e o socket.
    if pgrep -x larperd >/dev/null 2>&1; then
        echo "== parando o larperd que estava rodando"
        pkill -x larperd || true
        sleep 1
    fi
}

if [ "$REMOVER" = 1 ]; then
    systemctl --user disable --now larperd.service 2>/dev/null || true
    rm -f "$UNIDADE"
    systemctl --user daemon-reload 2>/dev/null || true
    parar
    $SUDO rm -f "$PREFIX/bin/larperd" "$PREFIX/bin/larper-gui" "$PREFIX/share/applications/larper-radmin.desktop"
    $SUDO rm -rf "$PREFIX/share/larper-radmin" "$PREFIX/lib/larper-radmin"
    for t in 16 24 32 48 64 128 256 512; do $SUDO rm -f "$PREFIX/share/icons/hicolor/${t}x$t/apps/larper-radmin.png"; done
    [ -f /etc/polkit-1/rules.d/50-larperradmin.rules ] && sudo rm -f /etc/polkit-1/rules.d/50-larperradmin.rules
    echo "larperRadmin removido (a identidade em ${IDENTIDADE%/*} ficou)."
    exit 0
fi

case $(uname -m) in
    x86_64 | amd64) ALVO=linux-x86_64 ;;
    *) echo "ainda não há pacote para $(uname -m); use --do-codigo" >&2; exit 1 ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

BAIXADO=0
if [ -n "$ARQUIVO" ]; then
    PACOTE=$ARQUIVO
elif [ "$DO_CODIGO" = 1 ]; then
    RAIZ=$(cd "$(dirname "$0")" && pwd)
    "$RAIZ/scripts/empacotar.sh" "$ALVO" "$TMP/dist"
    PACOTE=$TMP/dist/larperRadmin-$ALVO.tar.gz
else
    URL=https://github.com/$REPO/releases/latest/download/larperRadmin-$ALVO.tar.gz
    echo "== baixando $URL"
    PACOTE=$TMP/pacote.tar.gz
    BAIXADO=1
    if command -v curl >/dev/null 2>&1; then
        curl -fL --progress-bar -o "$PACOTE" "$URL"
        curl -fsSL -o "$PACOTE.sha256" "$URL.sha256" || { echo "falta o checksum do pacote" >&2; exit 1; }
    else
        wget -q --show-progress -O "$PACOTE" "$URL"
        wget -q -O "$PACOTE.sha256" "$URL.sha256" || { echo "falta o checksum do pacote" >&2; exit 1; }
    fi
fi

# Confere o .sha256 antes de instalar. Num pacote baixado, a ausência é erro; num arquivo
# local, só um aviso (quem passou o arquivo sabe de onde ele veio).
if [ -f "$PACOTE.sha256" ]; then
    esperado=$(cut -d' ' -f1 < "$PACOTE.sha256" | head -n1 | tr 'A-F' 'a-f')
    if command -v sha256sum >/dev/null 2>&1; then
        atual=$(sha256sum "$PACOTE" | cut -d' ' -f1)
    elif command -v shasum >/dev/null 2>&1; then
        atual=$(shasum -a 256 "$PACOTE" | cut -d' ' -f1)
    elif command -v openssl >/dev/null 2>&1; then
        atual=$(openssl dgst -sha256 "$PACOTE" | sed 's/.*= //')
    else
        echo "não achei sha256sum, shasum nem openssl para conferir o pacote" >&2
        exit 1
    fi
    if [ "$atual" != "$esperado" ]; then
        echo "checksum não confere: esperado $esperado, veio $atual" >&2
        exit 1
    fi
    echo "== checksum confere"
elif [ "$BAIXADO" = 1 ]; then
    echo "o release não publicou o checksum do pacote" >&2
    exit 1
else
    echo "aviso: sem $PACOTE.sha256 para conferir; instalando o arquivo local assim mesmo" >&2
fi

tar -C "$TMP" -xzf "$PACOTE"
SRC=$TMP/larperRadmin-$ALVO
[ -x "$SRC/bin/larperd" ] || { echo "pacote estranho: falta bin/larperd" >&2; exit 1; }

parar
echo "== copiando para $PREFIX"
$SUDO install -Dm755 "$SRC/bin/larperd" "$PREFIX/bin/larperd"
$SUDO install -Dm755 "$SRC/bin/larper-gui" "$PREFIX/bin/larper-gui"
$SUDO rm -rf "$PREFIX/lib/larper-radmin" "$PREFIX/share/larper-radmin"
$SUDO mkdir -p "$PREFIX/lib" "$PREFIX/share"
$SUDO cp -r "$SRC/lib/larper-radmin" "$PREFIX/lib/larper-radmin"
$SUDO cp -r "$SRC/share/larper-radmin" "$PREFIX/share/larper-radmin"
for t in 16 24 32 48 64 128 256 512; do
    $SUDO install -Dm644 "$SRC/share/icons/hicolor/${t}x$t/apps/larper-radmin.png" "$PREFIX/share/icons/hicolor/${t}x$t/apps/larper-radmin.png"
done
DESKTOP=$TMP/larper-radmin.desktop
cat > "$DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=larperRadmin
GenericName=VPN
Comment=Cliente do Radmin VPN
Exec=$PREFIX/bin/larper-gui
Icon=larper-radmin
Categories=Network;
Keywords=radmin;vpn;lan;
Terminal=false
EOF
$SUDO install -Dm644 "$DESKTOP" "$PREFIX/share/applications/larper-radmin.desktop"
command -v update-desktop-database >/dev/null 2>&1 && $SUDO update-desktop-database -q "$PREFIX/share/applications" 2>/dev/null || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && $SUDO gtk-update-icon-cache -qtf "$PREFIX/share/icons/hicolor" 2>/dev/null || true

echo "== dando ao larperd a permissão da interface virtual (CAP_NET_ADMIN)"
if ! sudo setcap cap_net_admin+ep "$PREFIX/bin/larperd"; then
    echo "   não deu: o larperd funciona sem a interface, e a janela oferece dar a permissão depois."
fi

# O DNS .larper: o systemd-resolved só deixa mudar o DNS de uma interface com o polkit (a
# capacidade do daemon não basta nas versões novas). A regra vale só para este usuário e só
# para as interfaces larperN (a mesma de src/dns.zig, regraPolkit).
if command -v resolvectl >/dev/null 2>&1 && [ -d /etc/polkit-1 ]; then
    USUARIO=$(id -un)
    case $USUARIO in *[!A-Za-z0-9._-]*) USUARIO="" ;; esac
    if [ -n "$USUARIO" ]; then
        echo "== regra do polkit para o DNS .larper (/etc/polkit-1/rules.d/50-larperradmin.rules)"
        sudo mkdir -p /etc/polkit-1/rules.d
        sudo tee /etc/polkit-1/rules.d/50-larperradmin.rules >/dev/null <<EOF
// larperRadmin: o larperd configura o DNS .larper das interfaces larperN sem pedir senha.
polkit.addRule(function (action, subject) {
    var acoes = ["org.freedesktop.resolve1.set-dns-servers", "org.freedesktop.resolve1.set-domains",
                 "org.freedesktop.resolve1.set-default-route", "org.freedesktop.resolve1.revert"];
    if (acoes.indexOf(action.id) < 0 || subject.user != "$USUARIO") return polkit.Result.NOT_HANDLED;
    var ifname = action.lookup("ifname");
    if (ifname && !/^larper[0-9]+\$/.test(ifname)) return polkit.Result.NOT_HANDLED;
    return polkit.Result.YES;
});
EOF
        sudo chmod 644 /etc/polkit-1/rules.d/50-larperradmin.rules
    fi
fi

if [ ! -f "$IDENTIDADE" ]; then
    echo
    echo "Este computador ainda não está registrado no Radmin."
    printf "Nome deste computador (como os outros vão ver): "
    # Com `curl | sh`, a entrada padrão é o próprio script: a resposta vem do terminal.
    read -r NOME </dev/tty || NOME=""
    if [ -n "$NOME" ]; then
        "$PREFIX/bin/larperd" registrar --nome "$NOME"
    else
        echo "sem nome: registre depois com  larperd registrar --nome NOME"
    fi
fi

# O caminho na linha ExecStart: entre aspas, com \ e " escapados e % e $ dobrados (senão o
# systemd os lê como especificador e variável).
caminho_unidade() {
    printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/%/%%/g' -e 's/\$/$$/g')"
}

if [ "$SEM_SERVICO" = 0 ]; then
    echo "== unidade do systemd em $UNIDADE"
    mkdir -p "$UNIDADE_DIR"
    EXEC=$(caminho_unidade "$PREFIX/bin/larperd")
    # Sem After=network-online.target: é um alvo do systemd do sistema, e numa unidade de
    # usuário não espera nada. O "encerrar" da janela sai com 0 e não reinicia; a troca de
    # identidade sai com 75 e pede para subir de novo; 76 é outro larperd já atendendo.
    # A saída vai para o mesmo larperd.log que a janela mostra.
    cat > "$UNIDADE" <<EOF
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
echo "pronto. Abra o larperRadmin pelo menu (ou $PREFIX/bin/larper-gui)."
[ "$SEM_SERVICO" = 0 ] && echo "O serviço: systemctl --user status larperd · o log: journalctl --user -u larperd -f"
exit 0
