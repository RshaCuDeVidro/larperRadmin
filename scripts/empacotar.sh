#!/bin/sh
# Monta o pacote de uma plataforma, em ReleaseSafe, do jeito que o CI publica nos releases:
#
#   ./scripts/empacotar.sh linux-x86_64   [pasta]   -> larperRadmin-linux-x86_64.tar.gz
#   ./scripts/empacotar.sh windows-x86_64 [pasta]   -> larperRadmin-windows-x86_64.zip
#
# Dentro do pacote: bin/ (larperd e a janela; no Windows, SDL3.dll e wintun.dll junto),
# share/larper-radmin/fonts, os ícones e a licença. No Linux, a libSDL3 vai em
# lib/larper-radmin (a janela a procura ali antes da do sistema). O Linux é compilado para a
# máquina onde roda (no CI, o Ubuntu 22.04, pela glibc antiga); o Windows, de qualquer lugar.
set -eu

ALVO=${1:?uso: empacotar.sh linux-x86_64|windows-x86_64 [pasta]}
RAIZ=$(cd "$(dirname "$0")/.." && pwd)
DIST=$(mkdir -p "${2:-$RAIZ/dist}" && cd "${2:-$RAIZ/dist}" && pwd)
NOME=larperRadmin-$ALVO
ETAPA=$DIST/.etapa-$ALVO
rm -rf "$ETAPA"
mkdir -p "$ETAPA"
PKG=$ETAPA/$NOME

case $ALVO in
    linux-x86_64) ZT=native ;;
    windows-x86_64) ZT=x86_64-windows-gnu ;;
    *) echo "alvo desconhecido: $ALVO (ARM64 ainda não tem SDL3)" >&2; exit 1 ;;
esac

echo "== compilando $ALVO"
# -Dcpu=baseline: o x86-64 básico. Com o "native", o binário sai com as instruções da máquina do
# CI (AVX-512, por exemplo) e morre com "Illegal instruction" num processador mais velho.
(cd "$RAIZ" && zig build larperd gui -Doptimize=ReleaseSafe -Dtarget="$ZT" -Dcpu=baseline --prefix "$PKG")
rm -f "$PKG"/bin/*.pdb

mkdir -p "$PKG/share/larper-radmin"
cp "$RAIZ/LICENSE" "$PKG/LICENSE"
# A janela é GPL-3.0 (feita com o LarperKit); o motor, MIT.
cp "$RAIZ/src/gui/LICENSE" "$PKG/LICENSE-larper-gui"
for t in 16 24 32 48 64 128 256 512; do
    install -Dm644 "$RAIZ/assets/icon-$t.png" "$PKG/share/icons/hicolor/${t}x$t/apps/larper-radmin.png"
done
cp "$RAIZ/assets/icon.svg" "$PKG/share/larper-radmin/icon.svg"

case $ALVO in
    linux-*)
        # A libSDL3 com que a janela foi ligada, para quem não a tem (Debian, Ubuntu...).
        SDL_DIR=$(pkg-config --variable=libdir sdl3)
        mkdir -p "$PKG/lib/larper-radmin"
        cp -L "$SDL_DIR/libSDL3.so.0" "$PKG/lib/larper-radmin/libSDL3.so.0"
        tar -C "$ETAPA" -czf "$DIST/$NOME.tar.gz" "$NOME"
        ARQ=$DIST/$NOME.tar.gz
        ;;
    windows-*)
        cp "$RAIZ/assets/icon.ico" "$PKG/share/larper-radmin/icon.ico"
        rm -f "$DIST/$NOME.zip"
        if command -v zip >/dev/null 2>&1; then
            (cd "$ETAPA" && zip -qr "$DIST/$NOME.zip" "$NOME")
        else
            python3 -I -c 'import shutil,sys; shutil.make_archive(sys.argv[1], "zip", sys.argv[2], sys.argv[3])' "$DIST/$NOME" "$ETAPA" "$NOME"
        fi
        ARQ=$DIST/$NOME.zip
        ;;
esac
rm -rf "$ETAPA"
(cd "$DIST" && sha256sum "$(basename "$ARQ")" > "$(basename "$ARQ").sha256")
echo "== pronto: $ARQ"
