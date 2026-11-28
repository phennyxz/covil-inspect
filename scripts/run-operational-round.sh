#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
# shellcheck source=scripts/scanner-data-config.sh
. "$SCRIPT_DIR/scanner-data-config.sh"
covil_load_scanner_data_config "$SCRIPT_DIR"
DATA_HOME=$COVIL_INSPECT_DATA_HOME

[[ $# -eq 0 ]] || { printf '%s\n' 'Uso: bash scripts/run-operational-round.sh' >&2; exit 2; }
[[ $(id -u) -ne 0 ]] || { printf '%s\n' 'Execute a rodada como usuário comum.' >&2; exit 2; }
[[ -r "$DATA_HOME/scanner-data.env" ]] || { printf '%s\n' 'Dados de inspeção ainda não foram preparados; execute prepare-scanner-data.sh --apply all.' >&2; exit 2; }
exec 9>"$DATA_HOME/.prepare.lock"
flock -s 9

for component in clamav yara osv-scanner gitleaks retirejs semgrep; do
  root="$DATA_HOME/$component"
  record="$DATA_HOME/metadata/$component.json"
  python3 "$SCRIPT_DIR/scanner-data-utils.py" verify --root "$root" --record "$record" --component "$component" --full-hash
done
[[ -r "$COVIL_CLAMAV_DB/main.cvd" || -r "$COVIL_CLAMAV_DB/main.cld" ]] || { printf '%s\n' 'Base main do ClamAV ausente.' >&2; exit 2; }
[[ -r "$COVIL_CLAMAV_DB/daily.cvd" || -r "$COVIL_CLAMAV_DB/daily.cld" ]] || { printf '%s\n' 'Base daily do ClamAV ausente.' >&2; exit 2; }
[[ -r "$COVIL_CLAMAV_CERTS/clamav.crt" ]] || { printf '%s\n' 'Certificado ClamAV ausente.' >&2; exit 2; }
[[ -r "$COVIL_YARA_RULES" && "$COVIL_YARA_RULES_LICENSE" == MIT ]] || { printf '%s\n' 'Regras/licença YARA ausentes ou incompatíveis.' >&2; exit 2; }
[[ -r "$COVIL_OSV_DB/osv-scalibr" && -d "$COVIL_OSV_DB/osv-scalibr" ]] || { printf '%s\n' 'Base OSV offline ausente.' >&2; exit 2; }
[[ -r "$COVIL_RETIRE_DB" ]] || { printf '%s\n' 'Base Retire.js ausente.' >&2; exit 2; }
[[ -r "$COVIL_SEMGREP_RULES" && "$COVIL_SEMGREP_RULES_LICENSE" == MIT ]] || { printf '%s\n' 'Regras/licença Semgrep ausentes ou incompatíveis.' >&2; exit 2; }

cd "$ROOT_DIR"
npm run build
COVIL_RUN_REAL_SCANS=1 node --test dist/test/operational-round.test.js
