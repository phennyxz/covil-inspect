#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
# shellcheck source=scripts/scanner-data-config.sh
. "$SCRIPT_DIR/scanner-data-config.sh"
covil_load_scanner_data_config "$SCRIPT_DIR"

YARA_COMMIT=e0a0be54aa1e11ccfd6854e4f19e9476f328fd84
RETIRE_COMMIT=da66c52a5a5a60f949d19adc04c0bd8ea38a24b9
OSV_VERSION=2.7.1
CLAMAV_VERSION=1.5.4
YARA_VERSION=4.5.0
RETIRE_VERSION=6.1.2
SEMGREP_VERSION=1.187.0
GITLEAKS_VERSION=8.30.1
DATA_HOME=${COVIL_INSPECT_DATA_HOME:-${HOME:?HOME is required}/.local/share/covil-inspect}
CONFIG_HOME=${HOME:?HOME is required}/.local/share/covil-inspect
CONFIG_FILE=$CONFIG_HOME/scanner-data.env
METADATA="$DATA_HOME/metadata"
apply=0
update=0
component=
work_dirs=()
pending_record=

usage() {
  printf '%s\n' 'Uso: bash scripts/prepare-scanner-data.sh [--apply] [--update] <clamav|yara|osv-scanner|retirejs|semgrep|gitleaks|all>'
  printf '%s\n' 'Sem --apply apresenta somente o plano. --update atualiza somente os feeds mutáveis ClamAV/OSV; requer --apply.'
}

while (($#)); do
  case "$1" in
    --apply) apply=1 ;;
    --update) update=1 ;;
    -h|--help) usage; exit 0 ;;
    clamav|yara|osv-scanner|retirejs|semgrep|gitleaks|all)
      [[ -z "$component" ]] || { usage >&2; exit 2; }
      component=$1 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
[[ -n "$component" ]] || { usage >&2; exit 2; }
if (( update )) && [[ "$component" != all && "$component" != clamav && "$component" != osv-scanner ]]; then
  printf '%s\n' '--update aplica-se somente a clamav/osv-scanner ou all; YARA e Retire.js usam snapshots fixados.' >&2
  exit 2
fi
if (( update && ! apply )); then printf '%s\n' '--update exige também --apply para qualquer alteração.' >&2; exit 2; fi

components=(clamav yara osv-scanner gitleaks retirejs semgrep)
if [[ "$component" != all ]]; then components=("$component"); fi

plan_component() {
  case "$1" in
    clamav) printf 'ClamAV %s: bases oficiais via freshclam, certificados locais do pacote e validação por sigtool/clamscan; destino %s/clamav.\n' "$CLAMAV_VERSION" "$DATA_HOME" ;;
    yara) printf 'YARA %s: snapshot ReversingLabs %s (MIT), consolidação, compilação/scan de verificação; destino %s/yara/rules.yar.\n' "$YARA_VERSION" "$YARA_COMMIT" "$DATA_HOME" ;;
    osv-scanner) printf 'OSV-Scanner %s: scan source --offline-vulnerabilities --download-offline-databases com cache em %s/osv; licença dos dados OSV agregados é mista por origem.\n' "$OSV_VERSION" "$DATA_HOME" ;;
    gitleaks) printf 'Gitleaks %s: sem aquisição; registra proveniência das regras embutidas no binário MIT.\n' "$GITLEAKS_VERSION" ;;
    retirejs) printf 'Retire.js %s: jsrepository-v5.json do commit %s (Apache-2.0), JSON validado; destino %s/retire.\n' "$RETIRE_VERSION" "$RETIRE_COMMIT" "$DATA_HOME" ;;
    semgrep) printf 'Semgrep CE %s: copia e valida regras locais MIT do checkout; destino %s/semgrep.\n' "$SEMGREP_VERSION" "$DATA_HOME" ;;
  esac
}

printf 'Plano de preparação de dados locais: %s\n' "$DATA_HOME"
if (( update )); then printf '%s\n' 'Modo: atualização explícita dos feeds ClamAV/OSV; snapshots YARA/Retire.js permanecem nos commits fixados.'; else printf '%s\n' 'Modo: preparação inicial/idempotente; feeds válidos existentes não serão atualizados.'; fi
for item in "${components[@]}"; do plan_component "$item"; done
if (( ! apply )); then printf '%s\n' 'Plano apenas. Revise as origens e licenças; para aplicar, acrescente --apply.'; exit 0; fi
if [[ $(id -u) -eq 0 ]]; then printf '%s\n' 'Execute como usuário comum; o preparo não usa sudo nem altera diretórios do sistema.' >&2; exit 2; fi
[[ "$DATA_HOME" == /* && "$DATA_HOME" != / ]] || { printf '%s\n' 'COVIL_INSPECT_DATA_HOME deve ser caminho absoluto diferente de /.' >&2; exit 2; }
if [[ -e "$DATA_HOME" && ( -L "$DATA_HOME" || ! -d "$DATA_HOME" ) ]]; then printf '%s\n' 'Diretório de dados existente não é um diretório real.' >&2; exit 2; fi
mkdir -p "$DATA_HOME" "$METADATA" "$DATA_HOME/.staging"
[[ $(stat -c '%u' "$DATA_HOME") == "$(id -u)" ]] || { printf '%s\n' 'Diretório de dados não pertence ao usuário atual.' >&2; exit 2; }
[[ ! -L "$METADATA" && -d "$METADATA" && ! -L "$DATA_HOME/.staging" && -d "$DATA_HOME/.staging" && ! -L "$DATA_HOME/.prepare.lock" ]] || {
  printf '%s\n' 'Metadados, staging ou lock não podem ser symlinks.' >&2
  exit 2
}
chmod 0700 "$DATA_HOME" "$METADATA" "$DATA_HOME/.staging"
cleanup() {
  local path
  for path in "${work_dirs[@]}"; do [[ -n "$path" ]] && rm -rf -- "$path"; done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
exec 9>"$DATA_HOME/.prepare.lock"
flock -x 9
# The private .staging directory is reserved for this script. With its exclusive
# lock held, entries left by an interrupted earlier run are no longer active.
find "$DATA_HOME/.staging" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +

manifest_path() { printf '%s/metadata/%s.json' "$DATA_HOME" "$1"; }
validate_existing() {
  local name=$1 root=$2 record
  record=$(manifest_path "$name")
  [[ -r "$record" && -d "$root" ]] || return 1
  python3 "$SCRIPT_DIR/scanner-data-utils.py" verify --root "$root" --record "$record" --component "$name" --full-hash >/dev/null
}
record_data() {
  local name=$1 root=$2 source=$3 version=$4 license_name=$5
  pending_record="$DATA_HOME/.staging/metadata-${name}.$$.json"
  work_dirs+=("$pending_record")
  python3 "$SCRIPT_DIR/scanner-data-utils.py" record --root "$root" --output "$pending_record" --component "$name" --source "$source" --version "$version" --license "$license_name"
}
publish_record() {
  local name=$1
  mv -f -- "$pending_record" "$(manifest_path "$name")"
  pending_record=
}
new_stage() {
  local name=$1 output_name=$2 path
  path=$(mktemp -d "$DATA_HOME/.staging/${name}.XXXXXX")
  work_dirs+=("$path")
  chmod 0700 "$path"
  printf -v "$output_name" '%s' "$path"
}
publish_dir() {
  local stage=$1 target=$2 backup="${2}.previous.$$"
  if [[ -e "$backup" ]]; then printf 'Backup inesperado impede publicação: %s\n' "$backup" >&2; return 1; fi
  if [[ -e "$target" ]]; then mv -- "$target" "$backup"; fi
  if mv -- "$stage" "$target"; then
    rm -rf -- "$backup"
  else
    [[ ! -e "$backup" || -e "$target" ]] || mv -- "$backup" "$target"
    return 1
  fi
}

version_is() {
  local tool=$1 expected=$2 output
  command -v "$tool" >/dev/null 2>&1 || { printf '%s: dependência ausente.\n' "$tool" >&2; return 1; }
  case "$tool" in
    gitleaks) output=$(timeout 15s "$tool" version 2>&1 | head -n 2 || true) ;;
    *) output=$(timeout 15s "$tool" --version 2>&1 | head -n 2 || true) ;;
  esac
  [[ "$output" == *"$expected"* ]] || { printf '%s incompatível; esperado %s, observado: %s\n' "$tool" "$expected" "${output//$'\n'/ }" >&2; return 1; }
}

make_empty_fixture() {
  local output_name=$1 created_fixture
  created_fixture=$(mktemp -d "$DATA_HOME/.staging/fixture.XXXXXX")
  work_dirs+=("$created_fixture")
  chmod 0700 "$created_fixture"
  printf -v "$output_name" '%s' "$created_fixture"
}

diagnose_freshclam_failure() {
  local log=$1 config=$2 database=$3 certificates=$4 category detail config_meta database_meta cert_meta
  if grep -Eiq 'permission denied|operation not permitted|read-only file system|access denied' "$log"; then
    category='permissões/acesso ao caminho'
  elif grep -Eiq 'certificate|signature|public key|verification|verify' "$log"; then
    category='certificado ou assinatura'
  elif grep -Eiq 'parse error|unknown option|invalid configuration|configuration syntax' "$log"; then
    category='configuração FreshClam'
  elif grep -Eiq "can.t open/parse the config file" "$log"; then
    category='abertura da configuração (permissão, política de acesso ou causa não detalhada)'
  elif grep -Eiq 'configuration|config file' "$log"; then
    category='configuração FreshClam'
  elif grep -Eiq 'resolve|DNS|timed out|timeout|network|HTTP|mirror|download|connection' "$log"; then
    category='download/rede'
  else
    category='falha operacional FreshClam não classificada'
  fi
  detail=$(tail -n 5 "$log" | tr -cd '\11\12\15\40-\176' | sed "s|$DATA_HOME|<data-home>|g")
  detail=${detail:0:600}
  config_meta=$(stat -c '%u:%a' "$config" 2>/dev/null || printf 'inacessível')
  database_meta=$(stat -c '%u:%a' "$database" 2>/dev/null || printf 'inacessível')
  cert_meta=$(stat -c '%u:%a' "$certificates" 2>/dev/null || printf 'inacessível')
  printf 'FreshClam falhou (%s). UID efetivo=%s; dono:modo config=%s, banco=%s, certificados=%s. Saída final: %s\n' \
    "$category" "$(id -u)" "$config_meta" "$database_meta" "$cert_meta" "${detail:-sem mensagem nativa}"
}

prepare_clamav() {
  local target="$DATA_HOME/clamav" stage cert_source cert count file fixture
  if (( ! update )) && validate_existing clamav "$target"; then printf '%s\n' 'ClamAV: base e proveniência já válidas; sem atualização.'; return; fi
  if (( ! update )) && [[ -e "$target" ]]; then printf '%s\n' 'ClamAV existente não passou na validação; use --update --apply para substituí-la após revisar.' >&2; return 1; fi
  version_is freshclam "$CLAMAV_VERSION"
  version_is sigtool "$CLAMAV_VERSION"
  version_is clamscan "$CLAMAV_VERSION"
  cert_source=${COVIL_CLAMAV_CERTS_SOURCE:-/etc/clamav/certs}
  [[ -d "$cert_source" && ! -L "$cert_source" ]] || { printf 'Certificados ClamAV ausentes/inseguros: %s\n' "$cert_source" >&2; return 1; }
  new_stage clamav stage
  mkdir -m 0700 "$stage/db" "$stage/certs"
  if (( update )) && [[ -d "$target/db" && -d "$target/certs" ]]; then cp -a -- "$target/db/." "$stage/db/"; cp -a -- "$target/certs/." "$stage/certs/"; fi
  count=0
  while IFS= read -r -d '' cert; do
    [[ -f "$cert" && ! -L "$cert" ]] || { printf '%s\n' 'Certificado ClamAV não é arquivo regular.' >&2; return 1; }
    openssl x509 -in "$cert" -noout >/dev/null 2>&1 || { printf 'Certificado ClamAV inválido: %s\n' "$(basename "$cert")" >&2; return 1; }
    install -m 0600 -- "$cert" "$stage/certs/$(basename "$cert")"
    count=$((count + 1))
  done < <(find "$cert_source" -maxdepth 1 -type f -name '*.crt' -print0)
  (( count > 0 )) || { printf '%s\n' 'Nenhum certificado ClamAV .crt foi encontrado no pacote instalado.' >&2; return 1; }
  [[ -r "$stage/certs/clamav.crt" ]] || { printf '%s\n' 'Certificado clamav.crt esperado pelo executor não foi encontrado.' >&2; return 1; }
  local conf
  conf=$(mktemp "$DATA_HOME/.staging/freshclam.XXXXXX.conf")
  work_dirs+=("$conf"); chmod 0600 "$conf"
  cat > "$conf" <<EOF
DatabaseDirectory $stage/db
CVDCertsDirectory $stage/certs
DatabaseMirror database.clamav.net
EOF
  local probe_log="$stage/freshclam-config-check.log" update_log="$stage/freshclam-update.log"
  if ! freshclam --config-file="$conf" --version >"$probe_log" 2>&1; then
    diagnose_freshclam_failure "$probe_log" "$conf" "$stage/db" "$stage/certs"
    return 1
  fi
  grep -Fq "ClamAV $CLAMAV_VERSION" "$probe_log" || { printf 'Configuração aceita por FreshClam, mas versão observada diverge de %s.\n' "$CLAMAV_VERSION" >&2; return 1; }
  [[ -r "$conf" && -x "$(dirname "$conf")" && -w "$stage/db" && -x "$stage/db" && -r "$stage/certs/clamav.crt" ]] || {
    printf 'Permissões insuficientes para FreshClam: UID=%s; configuração legível, banco gravável e certificado legível são obrigatórios.\n' "$(id -u)" >&2
    return 1
  }
  if ! freshclam --config-file="$conf" --cvdcertsdir="$stage/certs" --stdout >"$update_log" 2>&1; then
    diagnose_freshclam_failure "$update_log" "$conf" "$stage/db" "$stage/certs"
    return 1
  fi
  for file in "$stage"/db/main.cvd "$stage"/db/main.cld "$stage"/db/daily.cvd "$stage"/db/daily.cld; do
    [[ -f "$file" ]] || continue
    sigtool --info="$file" >/dev/null
  done
  [[ -f "$stage/db/main.cvd" || -f "$stage/db/main.cld" ]] || { printf '%s\n' 'Base oficial main do ClamAV ausente após freshclam.' >&2; return 1; }
  [[ -f "$stage/db/daily.cvd" || -f "$stage/db/daily.cld" ]] || { printf '%s\n' 'Base oficial daily do ClamAV ausente após freshclam.' >&2; return 1; }
  make_empty_fixture fixture
  printf 'COVIL harmless scanner-data validation\n' > "$fixture/empty.txt"
  clamscan --database="$stage/db" --cvdcertsdir="$stage/certs" --no-summary "$fixture/empty.txt" >/dev/null
  rm -f -- "$probe_log" "$update_log"
  chmod -R go-rwx "$stage"
  record_data clamav "$stage" 'https://database.clamav.net (FreshClam oficial); certificados do pacote local ClamAV' "$CLAMAV_VERSION" 'ClamAV official signature data; upstream terms apply (no single SPDX license declared)'
  publish_dir "$stage" "$target"
  publish_record clamav
  printf '%s\n' 'ClamAV: bases/certificados verificados, validados pelo scanner e publicados localmente.'
}

prepare_yara() {
  local target="$DATA_HOME/yara" stage repo fixture result
  if validate_existing yara "$target"; then printf '%s\n' 'YARA: snapshot fixado já válido; sem novo download.'; return; fi
  [[ ! -e "$target" ]] || { printf '%s\n' 'Snapshot YARA existente não passou na validação; mova-o para backup antes de preparar novamente.' >&2; return 1; }
  version_is yara "$YARA_VERSION"
  new_stage yara stage
  repo=$(mktemp -d "$DATA_HOME/.staging/yara-repo.XXXXXX"); work_dirs+=("$repo")
  git init -q "$repo"
  git -C "$repo" remote add origin https://github.com/reversinglabs/reversinglabs-yara-rules.git
  git -C "$repo" fetch --quiet --depth=1 origin "$YARA_COMMIT"
  [[ $(git -C "$repo" rev-parse FETCH_HEAD) == "$YARA_COMMIT" ]] || { printf '%s\n' 'Commit recebido do snapshot YARA diverge do fixado.' >&2; return 1; }
  git -C "$repo" checkout --quiet --detach "$YARA_COMMIT"
  grep -qi 'MIT License' "$repo/LICENSE" || { printf '%s\n' 'Licença MIT esperada do snapshot YARA ausente.' >&2; return 1; }
  install -m 0600 "$repo/LICENSE" "$stage/LICENSE"
  python3 "$SCRIPT_DIR/scanner-data-utils.py" bundle-yara --source "$repo/yara" --output "$stage/rules.yar" --manifest "$stage/source-files.json"
  make_empty_fixture fixture; printf 'benign fixture\n' > "$fixture/empty.txt"
  set +e
  yara --recursive --no-follow-symlinks --disable-console-logs "$stage/rules.yar" "$fixture" > "$stage/validation.out" 2>&1
  result=$?
  set -e
  [[ $result -eq 0 || $result -eq 1 ]] || { printf '%s\n' 'YARA recusou a compilação/validação do conjunto consolidado.' >&2; return 1; }
  rm -f -- "$stage/validation.out"
  chmod -R go-rwx "$stage"
  record_data yara "$stage" "https://github.com/reversinglabs/reversinglabs-yara-rules@$YARA_COMMIT" "$YARA_VERSION/$YARA_COMMIT" MIT
  publish_dir "$stage" "$target"
  publish_record yara
  printf '%s\n' 'YARA: regras consolidadas, compatibilidade validada por yara e snapshot publicado.'
}

prepare_osv() {
  local target="$DATA_HOME/osv" stage fixture output
  if (( ! update )) && validate_existing osv-scanner "$target"; then printf '%s\n' 'OSV-Scanner: cache offline válido; sem atualização.'; return; fi
  if (( ! update )) && [[ -e "$target" ]]; then printf '%s\n' 'Cache OSV existente não passou na validação; use --update --apply para substituí-lo após revisar.' >&2; return 1; fi
  version_is osv-scanner "$OSV_VERSION"
  new_stage osv stage
  if (( update )) && [[ -d "$target" ]]; then
    validate_existing osv-scanner "$target" || { printf '%s\n' 'Cache OSV atual inválido; recusei copiar para atualização.' >&2; return 1; }
    cp -a -- "$target/." "$stage/"
  fi
  make_empty_fixture fixture
  OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$stage" osv-scanner scan source --offline-vulnerabilities --download-offline-databases "$fixture"
  python3 "$SCRIPT_DIR/scanner-data-utils.py" validate-osv "$stage"
  output="$stage/validation.json"
  OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$stage" osv-scanner scan source --offline --offline-vulnerabilities --format=json "$fixture" > "$output"
  node -e 'JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"))' "$output"
  rm -f -- "$output"
  chmod -R go-rwx "$stage"
  record_data osv-scanner "$stage" 'https://osv-vulnerabilities.storage.googleapis.com via OSV-Scanner offline database downloader' "$OSV_VERSION" 'Mixed upstream licenses; see https://google.github.io/osv.dev/data/'
  publish_dir "$stage" "$target"
  publish_record osv-scanner
  printf '%s\n' 'OSV-Scanner: cache offline validado pela estrutura ZIP e por scan offline benigno.'
}

prepare_retirejs() {
  local target="$DATA_HOME/retire" stage fixture output
  if validate_existing retirejs "$target"; then printf '%s\n' 'Retire.js: snapshot fixado já válido; sem novo download.'; return; fi
  [[ ! -e "$target" ]] || { printf '%s\n' 'Snapshot Retire.js existente não passou na validação; mova-o para backup antes de preparar novamente.' >&2; return 1; }
  command -v node >/dev/null 2>&1 || { printf '%s\n' 'Node.js ausente para validar Retire.js.' >&2; return 1; }
  [[ $(node node_modules/retire/lib/cli.js --version 2>&1) == "$RETIRE_VERSION" ]] || { printf '%s\n' 'Retire.js local não corresponde à versão fixada.' >&2; return 1; }
  new_stage retirejs stage
  curl --fail --location --proto '=https' --tlsv1.2 --retry 2 --retry-connrefused --output "$stage/jsrepository.json" "https://raw.githubusercontent.com/RetireJS/retire.js/$RETIRE_COMMIT/repository/jsrepository-v5.json"
  curl --fail --location --proto '=https' --tlsv1.2 --retry 2 --retry-connrefused --output "$stage/LICENSE.md" "https://raw.githubusercontent.com/RetireJS/retire.js/$RETIRE_COMMIT/LICENSE.md"
  grep -q 'Apache License' "$stage/LICENSE.md" || { printf '%s\n' 'Licença Apache-2.0 da origem Retire.js não foi confirmada.' >&2; return 1; }
  python3 "$SCRIPT_DIR/scanner-data-utils.py" validate-retire "$stage/jsrepository.json"
  make_empty_fixture fixture; printf 'benign fixture\n' > "$fixture/empty.txt"
  output="$stage/validation.json"
  node node_modules/retire/lib/cli.js --path "$fixture" --jsrepo "$stage/jsrepository.json" --outputformat json --exitwith 0 --nocache > "$output"
  node -e 'JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"))' "$output"
  rm -f -- "$output"
  chmod -R go-rwx "$stage"
  record_data retirejs "$stage" "https://github.com/RetireJS/retire.js@$RETIRE_COMMIT/repository/jsrepository-v5.json" "$RETIRE_VERSION/$RETIRE_COMMIT" Apache-2.0
  publish_dir "$stage" "$target"
  publish_record retirejs
  printf '%s\n' 'Retire.js: snapshot v5 oficial e compatibilidade do adaptador validados.'
}

prepare_semgrep() {
  local target="$DATA_HOME/semgrep" stage fixture output local_repo_commit
  if validate_existing semgrep "$target"; then printf '%s\n' 'Semgrep: regras locais já válidas; sem cópia/download.'; return; fi
  [[ ! -e "$target" ]] || { printf '%s\n' 'Regras Semgrep existentes não passaram na validação; mova-as para backup antes de preparar.' >&2; return 1; }
  version_is semgrep "$SEMGREP_VERSION"
  new_stage semgrep stage
  install -m 0600 "$ROOT_DIR/rules/semgrep-hom003.yml" "$stage/semgrep-hom003.yml"
  install -m 0600 "$ROOT_DIR/rules/LICENSE-MIT.txt" "$stage/LICENSE-MIT.txt"
  make_empty_fixture fixture
  output="$stage/validation.json"
  semgrep scan --config="$stage/semgrep-hom003.yml" --metrics=off --disable-version-check --json "$fixture" > "$output"
  node -e 'JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"))' "$output"
  rm -f -- "$output"
  chmod -R go-rwx "$stage"
  local_repo_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)
  record_data semgrep "$stage" "COVIL Inspect repository rules/semgrep-hom003.yml@$local_repo_commit (local project source)" "$SEMGREP_VERSION" MIT
  publish_dir "$stage" "$target"
  publish_record semgrep
  printf '%s\n' 'Semgrep: regras locais copiadas e validadas pelo Semgrep sem configuração remota.'
}

prepare_gitleaks() {
  local target="$DATA_HOME/gitleaks" stage
  version_is gitleaks "$GITLEAKS_VERSION"
  if validate_existing gitleaks "$target"; then printf '%s\n' 'Gitleaks: regras embutidas e proveniência já registradas; sem aquisição.'; return; fi
  [[ ! -e "$target" ]] || { printf '%s\n' 'Proveniência Gitleaks inválida.' >&2; return 1; }
  new_stage gitleaks stage
  record_data gitleaks "$stage" 'regras embutidas no executável oficial gitleaks' "$GITLEAKS_VERSION" MIT
  publish_dir "$stage" "$target"
  publish_record gitleaks
  printf '%s\n' 'Gitleaks: sem dados externos; versão/licença das regras embutidas registradas.'
}

persist_config() {
  mkdir -p "$CONFIG_HOME"
  [[ ! -L "$CONFIG_HOME" && $(stat -c '%u' "$CONFIG_HOME") == "$(id -u)" ]] || { printf '%s\n' 'Diretório de configuração local não é seguro ou não pertence ao usuário.' >&2; return 1; }
  chmod 0700 "$CONFIG_HOME"
  local temporary="$CONFIG_FILE.$$"
  work_dirs+=("$temporary")
  {
    printf 'COVIL_INSPECT_DATA_HOME=%s\n' "$DATA_HOME"
    [[ -r "$(manifest_path clamav)" ]] && { printf 'COVIL_CLAMAV_DB=%s/clamav/db\n' "$DATA_HOME"; printf 'COVIL_CLAMAV_CERTS=%s/clamav/certs\n' "$DATA_HOME"; }
    [[ -r "$(manifest_path yara)" ]] && { printf 'COVIL_YARA_RULES=%s/yara/rules.yar\nCOVIL_YARA_RULES_LICENSE=MIT\n' "$DATA_HOME"; }
    [[ -r "$(manifest_path osv-scanner)" ]] && printf 'COVIL_OSV_DB=%s/osv\n' "$DATA_HOME"
    [[ -r "$(manifest_path retirejs)" ]] && printf 'COVIL_RETIRE_DB=%s/retire/jsrepository.json\n' "$DATA_HOME"
    [[ -r "$(manifest_path semgrep)" ]] && { printf 'COVIL_SEMGREP_RULES=%s/semgrep/semgrep-hom003.yml\nCOVIL_SEMGREP_RULES_LICENSE=MIT\n' "$DATA_HOME"; }
  } > "$temporary"
  chmod 0600 "$temporary"
  mv -f -- "$temporary" "$CONFIG_FILE"
  covil_load_scanner_data_config "$SCRIPT_DIR"
}

if (( update )); then
  printf '%s\n' 'Atualização solicitada; somente ClamAV e OSV-Scanner são feeds mutáveis.'
fi
for item in "${components[@]}"; do
  case "$item" in
    clamav) prepare_clamav ;;
    yara) prepare_yara ;;
    osv-scanner) prepare_osv ;;
    retirejs) prepare_retirejs ;;
    semgrep) prepare_semgrep ;;
    gitleaks) prepare_gitleaks ;;
  esac
done
persist_config
printf 'Configuração local persistida em %s/scanner-data.env (modo 0600).\n' "$DATA_HOME"
