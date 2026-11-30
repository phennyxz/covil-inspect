#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
real=0
control=
inspector=
while (($#)); do
  case "$1" in
    --real) real=1; shift ;;
    --control) (($# >= 2)) || { printf '%s\n' 'Uso: bash scripts/run-control-battery.sh [--real] [--control CTRL-NNN] [--inspector ID]' >&2; exit 2; }; control=$2; shift 2 ;;
    --inspector) (($# >= 2)) || { printf '%s\n' 'Uso: bash scripts/run-control-battery.sh [--real] [--control CTRL-NNN] [--inspector ID]' >&2; exit 2; }; inspector=$2; shift 2 ;;
    *) printf 'Argumento não autorizado: %s\n' "$1" >&2; exit 2 ;;
  esac
done

cd "$ROOT_DIR"
npm run build
node scripts/generate-control-vlgs.mjs --check

if ((real)); then
  [[ $(id -u) -ne 0 ]] || { printf '%s\n' 'Execute a bateria real como usuário comum.' >&2; exit 2; }
  # Load only the same allowlisted persisted scanner settings used by the operational runner.
  # shellcheck source=scripts/scanner-data-config.sh
  . "$SCRIPT_DIR/scanner-data-config.sh"
  covil_load_scanner_data_config "$SCRIPT_DIR"
  components=()
  case "$inspector" in
    clamav|yara|osv-scanner|gitleaks|retirejs|semgrep) components=("$inspector") ;;
    covil-ast|text) ;;
    '')
      case "$control" in
        CTRL-002|CTRL-003|CTRL-004|CTRL-005|CTRL-012|CTRL-013|CTRL-014) ;;
        CTRL-006) components=(clamav) ;;
        CTRL-007) components=(yara) ;;
        CTRL-008) components=(osv-scanner) ;;
        CTRL-009) components=(gitleaks) ;;
        CTRL-010) components=(retirejs) ;;
        CTRL-011) components=(semgrep) ;;
        CTRL-001|'') components=(clamav yara osv-scanner gitleaks retirejs semgrep) ;;
        *) printf 'Controle desconhecido: %s\n' "$control" >&2; exit 2 ;;
      esac ;;
    *) printf 'Inspetor não autorizado: %s\n' "$inspector" >&2; exit 2 ;;
  esac
  if ((${#components[@]})); then bash "$SCRIPT_DIR/run-operational-round.sh" --verify-only "${components[@]}"; fi
  export COVIL_CONTROL_REAL=1
fi

args=()
[[ -z "$control" ]] || args+=(--control "$control")
[[ -z "$inspector" ]] || args+=(--inspector "$inspector")
node scripts/run-control-battery.mjs "${args[@]}"
