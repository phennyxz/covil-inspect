#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
# shellcheck source=scripts/scanner-data-config.sh
. "$SCRIPT_DIR/scanner-data-config.sh"
covil_load_scanner_data_config "$SCRIPT_DIR"
DATA_HOME=$COVIL_INSPECT_DATA_HOME

verify_only=0
selected_inspector=
selected_components=()
if [[ "${1:-}" == --verify-only ]]; then
  verify_only=1
  shift
  selected_components=("$@")
elif [[ "${1:-}" == --inspector ]]; then
  [[ $# -eq 2 ]] || { printf '%s\n' 'Uso: bash scripts/run-operational-round.sh --inspector <clamav|yara|osv-scanner|gitleaks|retirejs|semgrep|covil-ast|text>' >&2; exit 2; }
  selected_inspector=$2
elif (($#)); then
  printf '%s\n' 'Uso: bash scripts/run-operational-round.sh [--verify-only [clamav|yara|osv-scanner|gitleaks|retirejs|semgrep...]] | --inspector <id>' >&2
  exit 2
fi
[[ $(id -u) -ne 0 ]] || { printf '%s\n' 'Execute a rodada como usuário comum.' >&2; exit 2; }
CONFIG_FILE=${HOME:?HOME is required}/.local/share/covil-inspect/scanner-data.env
[[ -r "$CONFIG_FILE" ]] || { printf '%s\n' 'Configuração persistida dos dados de inspeção ausente; execute prepare-scanner-data.sh --apply all.' >&2; exit 2; }
exec 9>"$DATA_HOME/.prepare.lock"
flock -s 9

all_components=(clamav yara osv-scanner gitleaks retirejs semgrep)
all_inspectors=(clamav yara osv-scanner gitleaks retirejs semgrep covil-ast text)
if [[ -n "$selected_inspector" ]]; then
  [[ " ${all_inspectors[*]} " == *" $selected_inspector "* ]] || { printf 'Inspetor não autorizado: %s\n' "$selected_inspector" >&2; exit 2; }
  case "$selected_inspector" in
    clamav|yara|osv-scanner|gitleaks|retirejs|semgrep) selected_components=("$selected_inspector") ;;
  esac
elif ((${#selected_components[@]} == 0)); then selected_components=("${all_components[@]}"); fi
for component in "${selected_components[@]}"; do
  [[ " ${all_components[*]} " == *" $component "* ]] || { printf 'Componente não autorizado para verificação: %s\n' "$component" >&2; exit 2; }
  python3 "$SCRIPT_DIR/scanner-data-utils.py" validate-component --home "$DATA_HOME" --component "$component" --full-hash --check-config
done
if (( verify_only )); then
  printf 'Integridade, conteúdo e mapeamento contratual verificados: %s.\n' "${selected_components[*]}"
  exit 0
fi

cd "$ROOT_DIR"
npm run build
if [[ -n "$selected_inspector" ]]; then
  COVIL_RUN_REAL_SCANS=1 COVIL_RUN_REAL_INSPECTOR="$selected_inspector" node --test dist/test/operational-round.test.js
else
  COVIL_RUN_REAL_SCANS=1 node --test dist/test/operational-round.test.js
fi
