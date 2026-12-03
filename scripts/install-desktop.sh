#!/usr/bin/env bash
set -euo pipefail

apply=0
if [[ "${1:-}" == "--apply" && $# -eq 1 ]]; then apply=1
elif [[ $# -ne 0 ]]; then printf '%s\n' 'Uso: bash scripts/install-desktop.sh [--apply]' >&2; exit 2
fi
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
APP_DIR="${HOME:?HOME is required}/.local/opt/covil-inspect"
BIN_DIR="$HOME/.local/bin"
DESKTOP_DIR="$HOME/.local/share/applications"
LAUNCHER="$BIN_DIR/covil-inspect"
ENTRY="$DESKTOP_DIR/org.covil.inspect.desktop"

node_version=$(node --version 2>/dev/null || true)
if [[ ! "$node_version" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  printf 'Node.js >=22.13.0 é necessário; detectado: %s\n' "${node_version:-indisponível}" >&2; exit 1
fi
node_major=${BASH_REMATCH[1]}; node_minor=${BASH_REMATCH[2]}
if (( node_major < 22 || (node_major == 22 && node_minor < 13) )); then
  printf 'Node.js >=22.13.0 é necessário; detectado: %s\n' "$node_version" >&2; exit 1
fi
if [[ ! -d "$ROOT_DIR/dist/src/operator" || ! -d "$ROOT_DIR/node_modules" || -L "$ROOT_DIR/node_modules" ]]; then
  printf '%s\n' 'Build/dependências ausentes. Execute npm ci e npm run build após revisar a origem do checkout.' >&2; exit 1
fi
printf 'Instalação no usuário atual, sem sudo: %s\n' "$APP_DIR"
if (( ! apply )); then printf '%s\n' 'Plano somente leitura. Revise e execute novamente com --apply para instalar/atualizar.'; exit 0; fi
mkdir -p -- "$HOME/.local/opt" "$BIN_DIR" "$DESKTOP_DIR"
[[ ! -L "$APP_DIR" && ! -L "$BIN_DIR" && ! -L "$DESKTOP_DIR" ]] || { printf '%s\n' 'Diretório de instalação não pode ser link simbólico.' >&2; exit 1; }
if [[ -e "$APP_DIR" && ! -d "$APP_DIR" ]]; then printf '%s\n' 'Destino de instalação não é diretório.' >&2; exit 1; fi
stage=$(mktemp -d "$HOME/.local/opt/.covil-inspect-stage.XXXXXX")
trap '[[ -z "$stage" ]] || rm -rf -- "$stage"' EXIT
cp -a -- "$ROOT_DIR/dist" "$ROOT_DIR/node_modules" "$ROOT_DIR/package.json" "$stage/"
cp -a -- "$ROOT_DIR/docs" "$stage/docs"
mkdir -m 0755 "$stage/scripts"
cp -- "$ROOT_DIR/scripts/check-dependencies.sh" "$ROOT_DIR/scripts/scanner-data-config.sh" "$ROOT_DIR/scripts/scanner-data-utils.py" "$stage/scripts/"
printf '#!/usr/bin/env bash\nset -euo pipefail\nexec node %q/dist/src/operator/cli.js "$@"\n' "$APP_DIR" > "$stage/covil-inspect"
chmod 0755 "$stage/covil-inspect"
backup=$(mktemp -d "$HOME/.local/opt/.covil-inspect-backup.XXXXXX")
if [[ -d "$APP_DIR" ]]; then mv -- "$APP_DIR" "$backup/covil-inspect"; fi
if ! mv -- "$stage" "$APP_DIR"; then
  if [[ -d "$backup/covil-inspect" ]]; then mv -- "$backup/covil-inspect" "$APP_DIR"; fi
  rmdir -- "$backup" 2>/dev/null || true
  exit 1
fi
stage=''
rm -rf -- "$backup"
install -m 0755 "$APP_DIR/covil-inspect" "$LAUNCHER"
cat > "$ENTRY" <<EOF
[Desktop Entry]
Type=Application
Name=COVIL Inspect
Name[pt_BR]=COVIL Inspect
Comment=Inspeção local de pacotes VLG e pareceres SDP
Exec=$LAUNCHER desktop
Terminal=true
Categories=Development;Security;
EOF
chmod 0644 "$ENTRY"
printf 'Instalado. Histórico/configurações permaneceram em ~/.local/share/covil-inspect e ~/.config/covil-inspect.\n'
