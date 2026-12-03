#!/usr/bin/env bash
set -euo pipefail

remove_data=0
if [[ "${1:-}" == "--remove-data" && $# -eq 1 ]]; then remove_data=1
elif [[ $# -ne 0 ]]; then printf '%s\n' 'Uso: bash scripts/uninstall-desktop.sh [--remove-data]' >&2; exit 2
fi
APP_DIR="${HOME:?HOME is required}/.local/opt/covil-inspect"
LAUNCHER="$HOME/.local/bin/covil-inspect"
ENTRY="$HOME/.local/share/applications/org.covil.inspect.desktop"
[[ "$APP_DIR" == "$HOME/.local/opt/covil-inspect" ]] || { printf '%s\n' 'Caminho de aplicativo inesperado.' >&2; exit 1; }
printf '%s\n' 'Será removido apenas o aplicativo, atalho e launcher locais. Ferramentas compartilhadas não serão removidas.'
read -r -p 'Confirmar desinstalação? [digite REMOVER] ' answer
[[ "$answer" == 'REMOVER' ]] || { printf '%s\n' 'Cancelado.'; exit 0; }
[[ ! -L "$APP_DIR" ]] || { printf '%s\n' 'Diretório do aplicativo é link simbólico; recusando.' >&2; exit 1; }
rm -rf -- "$APP_DIR"; rm -f -- "$LAUNCHER" "$ENTRY"
if (( remove_data )); then
  printf '%s\n' 'A opção --remove-data também remove histórico, quarentena local, configurações e evidências.'
  read -r -p 'Digite APAGAR-DADOS para confirmar a remoção permanente desses dados: ' data_answer
  if [[ "$data_answer" == 'APAGAR-DADOS' ]]; then
    [[ ! -L "$HOME/.local/share/covil-inspect" && ! -L "$HOME/.config/covil-inspect" ]] || { printf '%s\n' 'Diretório de dados é link simbólico; recusando.' >&2; exit 1; }
    rm -rf -- "$HOME/.local/share/covil-inspect" "$HOME/.config/covil-inspect"
  else printf '%s\n' 'Dados preservados.'; fi
else printf '%s\n' 'Dados preservados. Para removê-los, execute novamente com --remove-data e confirme explicitamente.'; fi
