#!/usr/bin/env bash
set -euo pipefail

apply=1
keep_old=0
for arg in "$@"; do
  case "$arg" in
    --apply) ;;
    --plan) apply=0 ;;
    --keep-old) keep_old=1 ;;
    --help|-h) printf '%s\n' 'Uso: bash scripts/install-desktop.sh [--plan] [--keep-old]'; exit 0 ;;
    *) printf 'Opção inválida: %s\n' "$arg" >&2; exit 2 ;;
  esac
done
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
APP_DIR="${HOME:?HOME is required}/.local/opt/covil-inspect"
OLD_DIR="$APP_DIR.old"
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
if [[ -d "$APP_DIR" ]]; then action=upgrade; else action=install; fi
printf 'Operação: %s; destino: %s; manter anterior: %s\n' "$action" "$APP_DIR" "$keep_old"
if (( ! apply )); then printf '%s\n' 'Plano somente leitura: npm ci, build limpo e instalação.'; exit 0; fi
if [[ $(id -u) -eq 0 ]]; then printf '%s\n' 'Execute como usuário comum.' >&2; exit 2; fi
cd "$ROOT_DIR"
npm ci --ignore-scripts
npm ls --all --json >/dev/null
node --input-type=module -e '
import fs from "node:fs";
const lock=JSON.parse(fs.readFileSync("package-lock.json","utf8"));
for(const [path,entry] of Object.entries(lock.packages)){
  if(!path||entry.optional||entry.link)continue;
  const actual=JSON.parse(fs.readFileSync(path+"/package.json","utf8"));
  if(actual.version!==entry.version)throw new Error("Versão divergente: "+path);
}
if(lock.packages["node_modules/minimatch"]?.version!=="11.0.10")throw new Error("Baseline minimatch divergente");
'
[[ ! -L "$ROOT_DIR/dist" && ! -L "$ROOT_DIR/node_modules" ]] || { printf '%s\n' 'Build/dependências não podem ser links simbólicos.' >&2; exit 1; }
rm -rf -- "$ROOT_DIR/dist"
npm run build
[[ -f "$ROOT_DIR/dist/src/operator/cli.js" ]] || exit 1
mkdir -p -- "$HOME/.local/opt" "$BIN_DIR" "$DESKTOP_DIR"
[[ ! -L "$APP_DIR" && ! -L "$OLD_DIR" && ! -L "$BIN_DIR" && ! -L "$DESKTOP_DIR" ]] || { printf '%s\n' 'Diretório de instalação não pode ser link simbólico.' >&2; exit 1; }
if [[ -e "$APP_DIR" && ! -d "$APP_DIR" ]]; then printf '%s\n' 'Destino de instalação não é diretório.' >&2; exit 1; fi
stage=$(mktemp -d "$HOME/.local/opt/.covil-inspect-stage.XXXXXX")
trap '[[ -z "$stage" ]] || rm -rf -- "$stage"' EXIT
cp -a -- "$ROOT_DIR/dist" "$ROOT_DIR/node_modules" "$ROOT_DIR/package.json" "$ROOT_DIR/package-lock.json" "$stage/"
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
if (( keep_old )) && [[ -d "$backup/covil-inspect" ]]; then
  if node --input-type=module -e '
import fs from "node:fs";
const dir=process.argv[1];
try{
  const manifest=JSON.parse(fs.readFileSync(dir+"/package.json","utf8"));
  const lock=JSON.parse(fs.readFileSync(dir+"/package-lock.json","utf8"));
  const installed=JSON.parse(fs.readFileSync(dir+"/node_modules/minimatch/package.json","utf8"));
  if(manifest.overrides?.minimatch!=="11.0.10"||lock.packages["node_modules/minimatch"]?.version!=="11.0.10"||installed.version!=="11.0.10")process.exit(1);
}catch{process.exit(1);}
' "$backup/covil-inspect"; then
    if [[ -e "$OLD_DIR" ]]; then rm -rf -- "$OLD_DIR"; fi
    mv -- "$backup/covil-inspect" "$OLD_DIR"
    printf 'Anterior preservado: %s\n' "$OLD_DIR"
  else
    printf '%s\n' 'Anterior sem baseline minimatch 11.0.10 verificável; não será mantido.' >&2
  fi
fi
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
