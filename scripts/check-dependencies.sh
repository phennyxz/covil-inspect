#!/usr/bin/env bash
set -u

SCRIPT_PATH=${BASH_SOURCE[0]}
SCRIPT_DIR=$(cd -- "${SCRIPT_PATH%/*}" && pwd -P)
# shellcheck source=scripts/scanner-data-config.sh
. "$SCRIPT_DIR/scanner-data-config.sh"
if ! covil_load_scanner_data_config "$SCRIPT_DIR"; then exit 2; fi

if [ "$#" -ne 0 ]; then printf '%s\n' 'Uso: bash scripts/check-dependencies.sh' >&2; exit 1; fi
incomplete=0
printf 'Sistema: %s; arquitetura: %s\n' "$(uname -s)" "$(uname -m)"
if [ -r /etc/os-release ]; then
  # The operating system owns this file; do not print arbitrary environment values.
  # shellcheck disable=SC1091
  . /etc/os-release
  printf 'Distribuição: %s %s\n' "${ID:-unknown}" "${VERSION_ID:-unknown}"
fi
if ! command -v timeout >/dev/null 2>&1; then printf '%s\n' 'timeout: ausente; diagnóstico incompleto'; exit 2; fi

check_data_record() {
  local component=$1 data_path record
  data_path=$(python3 "$SCRIPT_DIR/scanner-data-utils.py" contract --home "$COVIL_INSPECT_DATA_HOME" --component "$component" --field root)
  record=$(python3 "$SCRIPT_DIR/scanner-data-utils.py" contract --home "$COVIL_INSPECT_DATA_HOME" --component "$component" --field record)
  if python3 "$SCRIPT_DIR/scanner-data-utils.py" check-contract-config --home "$COVIL_INSPECT_DATA_HOME" --component "$component" >/dev/null 2>&1 \
    && [ -r "$record" ] && [ -d "$data_path" ] \
    && python3 "$SCRIPT_DIR/scanner-data-utils.py" verify --root "$data_path" --record "$record" --component "$component" >/dev/null 2>&1; then
    printf '%s: proveniência e tamanhos conferem; hashes completos serão conferidos antes da rodada operacional\n' "$component"
  else
    printf '%s: proveniência ausente ou inconsistente\n' "$component"
    incomplete=1
    return 1
  fi
}

check_command() {
  local name=$1 binary=$2 version probe_home probe_status probe_output
  CHECK_VERSION=
  if ! command -v "$binary" >/dev/null 2>&1; then printf '%s: ausente; operacional: não testado\n' "$name"; incomplete=1; return; fi
  if [ "$binary" = semgrep ]; then
    probe_home=$(mktemp -d "${TMPDIR:-/tmp}/covil-semgrep-version.XXXXXX") || { printf '%s\n' 'Semgrep: não foi possível criar HOME isolado para probe'; incomplete=1; return; }
    probe_output="$probe_home/version.out"
    HOME="$probe_home" XDG_CONFIG_HOME="$probe_home/.config" SEMGREP_SETTINGS_FILE="$probe_home/settings.yml" SEMGREP_SEND_METRICS=off timeout 10s "$binary" scan --disable-version-check --version >"$probe_output" 2>/dev/null
    probe_status=$?
    version=$(head -n 1 "$probe_output")
    rm -rf -- "$probe_home"
    if [ "$probe_status" -ne 0 ]; then version=; fi
  else
    if version=$(timeout 10s "$binary" --version 2>/dev/null); then probe_status=0; else probe_status=$?; fi
    version=${version%%$'\n'*}
  fi
  if [ "$probe_status" -eq 0 ] && [ -n "$version" ]; then
    printf '%s: instalado e executável (%s); operacional: não testado\n' "$name" "$version"
    CHECK_VERSION=$version
  else
    printf '%s: instalado, mas consulta de versão falhou; operacional: não testado\n' "$name"; incomplete=1
  fi
}

check_command Node.js node
if command -v node >/dev/null 2>&1; then
  if node -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>22 || (a===22 && b>=13) ? 0 : 1)' >/dev/null 2>&1; then printf '%s\n' 'Node.js: versão compatível'; else printf '%s\n' 'Node.js: versão incompatível (mínimo 22.13)'; incomplete=1; fi
fi
check_command npm npm
check_command ClamAV clamscan
case "$CHECK_VERSION" in 'ClamAV 1.5.4'*) printf '%s\n' 'ClamAV: versão correspondente ao adaptador experimental; há patch mais recente a validar';; *) printf '%s\n' 'ClamAV: versão não suportada pelo adaptador atual'; incomplete=1;; esac
clamav_contract_root=$(python3 "$SCRIPT_DIR/scanner-data-utils.py" contract --home "$COVIL_INSPECT_DATA_HOME" --component clamav --field root)
if [ -n "${COVIL_CLAMAV_DB:-}" ] && { [ -r "$COVIL_CLAMAV_DB/main.cvd" ] || [ -r "$COVIL_CLAMAV_DB/main.cld" ]; }; then
  if [ -r "${COVIL_CLAMAV_CERTS:-}/clamav.crt" ]; then
    printf 'ClamAV: snapshot local encontrado; data de atualização e scan operacional não testados\n'
    check_data_record clamav
  else printf '%s\n' 'ClamAV: certificados locais ausentes/inacessíveis'; incomplete=1; fi
else printf 'ClamAV: snapshot local não configurado ou inacessível (esperado em %s)\n' "$clamav_contract_root"; incomplete=1; fi
check_command YARA yara
if [ "$CHECK_VERSION" = '4.5.0' ]; then printf '%s\n' 'YARA: versão correspondente ao adaptador experimental'; else printf '%s\n' 'YARA: versão não suportada pelo adaptador atual'; incomplete=1; fi
if [ -n "${COVIL_YARA_RULES:-}" ] && [ -r "${COVIL_YARA_RULES}" ] && [ -f "${COVIL_YARA_RULES}" ]; then printf '%s\n' 'YARA: arquivo de regras legível; scan operacional não testado'; check_data_record yara; else printf '%s\n' 'YARA: regras não configuradas ou inacessíveis'; incomplete=1; fi
check_command OSV-Scanner osv-scanner
case "$CHECK_VERSION" in *2.7.1*) printf '%s\n' 'OSV-Scanner: versão compatível com o adaptador';; *) printf '%s\n' 'OSV-Scanner: versão incompatível'; incomplete=1;; esac
check_command Gitleaks gitleaks
case "$CHECK_VERSION" in *8.30.1*) printf '%s\n' 'Gitleaks: versão compatível com o adaptador';; *) printf '%s\n' 'Gitleaks: versão incompatível'; incomplete=1;; esac
check_command Semgrep semgrep
case "$CHECK_VERSION" in *1.187.0*) printf '%s\n' 'Semgrep CE: versão compatível com o adaptador';; *) printf '%s\n' 'Semgrep CE: versão incompatível'; incomplete=1;; esac
if [ -f /etc/ssl/certs/ca-certificates.crt ] && [ -r /etc/ssl/certs/ca-certificates.crt ]; then
  printf '%s\n' 'Semgrep: bundle público de CAs do sistema presente e legível (será montado somente para leitura)'
else
  printf '%s\n' 'Semgrep: CA bundle ausente/inacessível (/etc/ssl/certs/ca-certificates.crt); inicialização nativa indisponível'
  incomplete=1
fi
if command -v node >/dev/null 2>&1 && [ -r node_modules/retire/lib/cli.js ]; then
  retire_version=$(timeout 10s node node_modules/retire/lib/cli.js --version 2>/dev/null || true)
  if [ "$retire_version" = 6.1.2 ]; then printf 'Retire.js: instalado no lockfile e executável (%s); operacional: não testado\n' "$retire_version"; else printf 'Retire.js: versão incompatível ou consulta falhou (%s)\n' "${retire_version:-indisponível}"; incomplete=1; fi
else printf '%s\n' 'Retire.js: dependência local ausente; operacional: não testado'; incomplete=1; fi
if [ -n "${COVIL_OSV_DB:-}" ] && [ -d "$COVIL_OSV_DB" ] && [ -r "$COVIL_OSV_DB" ]; then printf '%s\n' 'OSV-Scanner: diretório de base configurado e legível'; check_data_record osv-scanner; else printf 'OSV-Scanner: base offline ausente/inacessível (esperada em %s)\n' "$(python3 "$SCRIPT_DIR/scanner-data-utils.py" contract --home "$COVIL_INSPECT_DATA_HOME" --component osv-scanner --field root)"; incomplete=1; fi
if [ -n "${COVIL_RETIRE_DB:-}" ] && [ -r "$COVIL_RETIRE_DB" ] && [ -f "$COVIL_RETIRE_DB" ]; then printf '%s\n' 'Retire.js: base local configurada e legível'; check_data_record retirejs; else printf 'Retire.js: base local ausente/inacessível (esperada em %s)\n' "$(python3 "$SCRIPT_DIR/scanner-data-utils.py" contract --home "$COVIL_INSPECT_DATA_HOME" --component retirejs --field root)"; incomplete=1; fi
if [ -n "${COVIL_SEMGREP_RULES:-}" ] && [ -r "$COVIL_SEMGREP_RULES" ] && [ -f "$COVIL_SEMGREP_RULES" ]; then printf '%s\n' 'Semgrep: arquivo local de regras legível'; check_data_record semgrep; else printf 'Semgrep: regras ausentes/inacessíveis (esperadas em %s)\n' "$(python3 "$SCRIPT_DIR/scanner-data-utils.py" contract --home "$COVIL_INSPECT_DATA_HOME" --component semgrep --field root)"; incomplete=1; fi
if check_data_record gitleaks; then printf '%s\n' 'Gitleaks: proveniência das regras embutidas validada'; else printf '%s\n' 'Gitleaks: proveniência ainda não preparada'; incomplete=1; fi
check_command bubblewrap bwrap
if command -v bwrap >/dev/null 2>&1; then
  if timeout 5s bwrap --unshare-all --die-with-parent --new-session --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev -- /usr/bin/true >/dev/null 2>&1; then
    printf '%s\n' 'Bubblewrap: namespace de teste criado; isso não valida o perfil completo de inspeção.'
  else
    printf '%s\n' 'Bubblewrap: falha ao criar namespace de teste; inspeções externas ficarão failed até correção administrativa da política local.'
    incomplete=1
  fi
fi
check_command prlimit prlimit
printf '%s\n' 'Nenhum scan de fixture foi executado; bases, licenças, integridade/atualidade de regras e permissões da quarentena em uso devem ser verificados separadamente.'
exit "$((incomplete * 2))"
