#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$SCRIPT_DIR/.."
[[ $(id -u) -ne 0 ]] || { echo 'Execute como usuário comum, sem sudo.' >&2; exit 2; }
if (($# > 1)); then echo 'Uso: bash scripts/run-coverage-controls.sh [inspector]' >&2; exit 2; fi
case "${1:-}" in ''|clamav|yara|osv-scanner|gitleaks|retirejs|semgrep) ;; *) echo 'Inspetor inválido.' >&2; exit 2;; esac
. "$SCRIPT_DIR/scanner-data-config.sh"
covil_load_scanner_data_config "$SCRIPT_DIR"
npm run build
COVIL_COVERAGE_REAL=1 node scripts/run-coverage-controls.mjs "$@"
