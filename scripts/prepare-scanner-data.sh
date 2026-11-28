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
defer_config_persist=0
persist_config_only=0
work_dirs=()
pending_record=

usage() {
  printf '%s\n' 'Uso: bash scripts/prepare-scanner-data.sh [--apply] [--update] <clamav|yara|osv-scanner|retirejs|semgrep|gitleaks|all>'
  printf '%s\n' 'Sem --apply apresenta somente o plano. --update captura dados ClamAV do diretório mantido pelo FreshClam do sistema e atualiza a base OSV; requer --apply.'
}

while (($#)); do
  case "$1" in
    --apply) apply=1 ;;
    --update) update=1 ;;
    --defer-config-persist) defer_config_persist=1 ;;
    --persist-config-only) persist_config_only=1 ;;
    -h|--help) usage; exit 0 ;;
    clamav|yara|osv-scanner|retirejs|semgrep|gitleaks|all)
      [[ -z "$component" ]] || { usage >&2; exit 2; }
      component=$1 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
[[ -n "$component" || $persist_config_only -eq 1 ]] || { usage >&2; exit 2; }
if (( persist_config_only )); then
  if (( ! apply || update )) || [[ -n "$component" ]]; then usage >&2; exit 2; fi
fi
if (( update )) && [[ "$component" != all && "$component" != clamav && "$component" != osv-scanner ]]; then
  printf '%s\n' '--update aplica-se somente a clamav/osv-scanner ou all; YARA e Retire.js usam snapshots fixados.' >&2
  exit 2
fi
if (( update && ! apply )); then printf '%s\n' '--update exige também --apply para qualquer alteração.' >&2; exit 2; fi

all_components=(clamav yara osv-scanner gitleaks retirejs semgrep)
components=("${all_components[@]}")
if (( persist_config_only )); then components=()
elif [[ "$component" != all ]]; then components=("$component"); fi

plan_component() {
  case "$1" in
    clamav) printf 'ClamAV %s: snapshot das bases oficiais mantidas pelo FreshClam do sistema (%s), certificados locais e validação por sigtool/clamscan; destino %s/clamav.\n' "$CLAMAV_VERSION" "${COVIL_CLAMAV_SYSTEM_DB:-/var/lib/clamav}" "$DATA_HOME" ;;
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
if [[ "$component" == all ]]; then
  overall_status=0
  for item in "${all_components[@]}"; do
    args=(--apply --defer-config-persist)
    if (( update )); then args+=(--update); fi
    args+=("$item")
    if bash "$SCRIPT_DIR/prepare-scanner-data.sh" "${args[@]}"; then
      printf 'RESULTADO %s: PASS\n' "$item"
    else
      printf 'RESULTADO %s: FAIL (preparação independente falhou; demais componentes continuam)\n' "$item" >&2
      overall_status=1
    fi
  done
  if bash "$SCRIPT_DIR/prepare-scanner-data.sh" --apply --persist-config-only; then
    printf 'RESULTADO configuração local: PASS (%s/scanner-data.env validado uma única vez)\n' "$CONFIG_HOME"
  else
    printf '%s\n' 'RESULTADO configuração local: FAIL (não foi possível validar/persistir uma única configuração consolidada)' >&2
    overall_status=1
  fi
  exit "$overall_status"
fi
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

component_root() {
  python3 "$SCRIPT_DIR/scanner-data-utils.py" contract --home "$DATA_HOME" --component "$1" --field root
}
manifest_path() {
  python3 "$SCRIPT_DIR/scanner-data-utils.py" contract --home "$DATA_HOME" --component "$1" --field record
}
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
  local tool=$1 expected=$2 output probe_home probe_output probe_status
  command -v "$tool" >/dev/null 2>&1 || { printf '%s: dependência ausente.\n' "$tool" >&2; return 1; }
  case "$tool" in
    gitleaks) output=$(timeout 15s "$tool" version 2>&1 | head -n 2 || true) ;;
    semgrep)
      probe_home=$(mktemp -d "$DATA_HOME/.staging/semgrep-version.XXXXXX")
      work_dirs+=("$probe_home")
      probe_output="$probe_home/version.out"
      set +e
      HOME="$probe_home" XDG_CONFIG_HOME="$probe_home/.config" SEMGREP_SETTINGS_FILE="$probe_home/settings.yml" SEMGREP_SEND_METRICS=off timeout 20s "$tool" scan --disable-version-check --version >"$probe_output" 2>&1
      probe_status=$?
      set -e
      if (( probe_status != 0 )); then
        output=$(head -n 2 "$probe_output" | tr '\n' ' ')
        rm -rf -- "$probe_home"
        if [[ -z "$output" ]]; then output="sem saída; processo terminou com código $probe_status"; fi
        printf 'Semgrep não concluiu o probe de versão local sem consulta remota (código %s): %s\n' "$probe_status" "${output:0:300}" >&2
        return 1
      fi
      output=$(head -n 2 "$probe_output")
      rm -rf -- "$probe_home"
      ;;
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

prepare_clamav() {
  local target stage cert_source db_source cert count file fixture base_count
  target=$(component_root clamav)
  if (( ! update )) && component_config_valid clamav; then printf '%s\n' 'ClamAV: base e proveniência já válidas; sem atualização.'; return; fi
  if (( ! update )) && [[ -e "$target" ]]; then printf '%s\n' 'ClamAV existente não passou na validação; use --update --apply para substituí-la após revisar.' >&2; return 1; fi
  version_is sigtool "$CLAMAV_VERSION"
  version_is clamscan "$CLAMAV_VERSION"
  db_source=${COVIL_CLAMAV_SYSTEM_DB:-/var/lib/clamav}
  cert_source=${COVIL_CLAMAV_CERTS_SOURCE:-/etc/clamav/certs}
  [[ -d "$db_source" && ! -L "$db_source" ]] || { printf 'Bases mantidas pelo FreshClam não encontradas ou inseguras: %s. Atualize-as pelo procedimento normal do sistema e repita o snapshot.\n' "$db_source" >&2; return 1; }
  [[ -d "$cert_source" && ! -L "$cert_source" ]] || { printf 'Certificados ClamAV ausentes/inseguros: %s\n' "$cert_source" >&2; return 1; }
  new_stage clamav stage
  mkdir -m 0700 "$stage/db" "$stage/certs"
  base_count=0
  while IFS= read -r -d '' file; do
    [[ -f "$file" && ! -L "$file" && -r "$file" ]] || { printf 'Base ClamAV não é arquivo regular legível: %s\n' "$(basename "$file")" >&2; return 1; }
    install -m 0600 -- "$file" "$stage/db/$(basename "$file")"
    base_count=$((base_count + 1))
  done < <(find "$db_source" -maxdepth 1 -type f \( -name '*.cvd' -o -name '*.cld' -o -name '*.cvd.sign' -o -name '*.cld.sign' \) -print0)
  (( base_count > 0 )) || { printf 'Nenhuma base CVD/CLD legível no diretório FreshClam %s.\n' "$db_source" >&2; return 1; }
  count=0
  while IFS= read -r -d '' cert; do
    [[ -f "$cert" && ! -L "$cert" ]] || { printf '%s\n' 'Certificado ClamAV não é arquivo regular.' >&2; return 1; }
    openssl x509 -in "$cert" -noout >/dev/null 2>&1 || { printf 'Certificado ClamAV inválido: %s\n' "$(basename "$cert")" >&2; return 1; }
    install -m 0600 -- "$cert" "$stage/certs/$(basename "$cert")"
    count=$((count + 1))
  done < <(find "$cert_source" -maxdepth 1 -type f -name '*.crt' -print0)
  (( count > 0 )) || { printf '%s\n' 'Nenhum certificado ClamAV .crt foi encontrado no pacote instalado.' >&2; return 1; }
  [[ -r "$stage/certs/clamav.crt" ]] || { printf '%s\n' 'Certificado clamav.crt esperado pelo executor não foi encontrado.' >&2; return 1; }
  for file in "$stage"/db/main.cvd "$stage"/db/main.cld "$stage"/db/daily.cvd "$stage"/db/daily.cld "$stage"/db/bytecode.cvd "$stage"/db/bytecode.cld; do
    [[ -f "$file" ]] || continue
    sigtool --info="$file" >/dev/null || { printf 'sigtool não validou %s\n' "$(basename "$file")" >&2; return 1; }
  done
  [[ -f "$stage/db/main.cvd" || -f "$stage/db/main.cld" ]] || { printf '%s\n' 'Base oficial main ausente no snapshot do diretório FreshClam.' >&2; return 1; }
  [[ -f "$stage/db/daily.cvd" || -f "$stage/db/daily.cld" ]] || { printf '%s\n' 'Base oficial daily ausente no snapshot do diretório FreshClam.' >&2; return 1; }
  make_empty_fixture fixture
  printf 'COVIL harmless scanner-data validation\n' > "$fixture/empty.txt"
  clamscan --database="$stage/db" --cvdcertsdir="$stage/certs" --no-summary "$fixture/empty.txt" >/dev/null || { printf '%s\n' 'ClamAV não carregou/validou o snapshot local com os certificados copiados.' >&2; return 1; }
  chmod -R go-rwx "$stage"
  record_data clamav "$stage" "snapshot local de $db_source (bases oficiais já mantidas pelo FreshClam do sistema); certificados do pacote em $cert_source" "$CLAMAV_VERSION" 'ClamAV official signature data; upstream terms apply (no single SPDX license declared)'
  publish_dir "$stage" "$target"
  publish_record clamav
  printf '%s\n' 'ClamAV: bases/certificados verificados, validados pelo scanner e publicados localmente.'
}

prepare_yara() {
  local target stage repo fixture result
  target=$(component_root yara)
  if component_config_valid yara; then printf '%s\n' 'YARA: snapshot fixado e licença já válidos; sem novo download.'; return; fi
  [[ ! -e "$target" ]] || { printf '%s\n' 'Snapshot YARA existente não passou na validação; mova-o para backup antes de preparar novamente.' >&2; return 1; }
  version_is yara "$YARA_VERSION"
  new_stage yara stage
  repo=$(mktemp -d "$DATA_HOME/.staging/yara-repo.XXXXXX"); work_dirs+=("$repo")
  git init -q "$repo"
  git -C "$repo" remote add origin https://github.com/reversinglabs/reversinglabs-yara-rules.git
  git -C "$repo" fetch --quiet --depth=1 origin "$YARA_COMMIT"
  [[ $(git -C "$repo" rev-parse FETCH_HEAD) == "$YARA_COMMIT" ]] || { printf '%s\n' 'Commit recebido do snapshot YARA diverge do fixado.' >&2; return 1; }
  git -C "$repo" checkout --quiet --detach "$YARA_COMMIT"
  python3 "$SCRIPT_DIR/scanner-data-utils.py" validate-mit-license "$repo/LICENSE"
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
  local target stage fixture output
  target=$(component_root osv-scanner)
  if (( ! update )) && component_config_valid osv-scanner; then printf '%s\n' 'OSV-Scanner: cache offline com npm validado; sem atualização.'; return; fi
  if (( ! update )) && [[ -e "$target" ]]; then printf '%s\n' 'Cache OSV existente não passou na validação; use --update --apply para substituí-lo após revisar.' >&2; return 1; fi
  version_is osv-scanner "$OSV_VERSION"
  new_stage osv stage
  if (( update )) && [[ -d "$target" ]]; then
    validate_existing osv-scanner "$target" || { printf '%s\n' 'Cache OSV atual inválido; recusei copiar para atualização.' >&2; return 1; }
    cp -a -- "$target/." "$stage/"
  fi
  make_empty_fixture fixture
  cat > "$fixture/package.json" <<'EOF'
{"name":"covil-osv-data-bootstrap","version":"1.0.0","private":true,"dependencies":{"minimist":"1.2.8"}}
EOF
  cat > "$fixture/package-lock.json" <<'EOF'
{"name":"covil-osv-data-bootstrap","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"covil-osv-data-bootstrap","version":"1.0.0","dependencies":{"minimist":"1.2.8"}},"node_modules/minimist":{"version":"1.2.8","resolved":"https://registry.npmjs.org/minimist/-/minimist-1.2.8.tgz"}}}
EOF
  OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$stage" osv-scanner scan source --data-source=native --offline-vulnerabilities --download-offline-databases "$fixture"
  python3 "$SCRIPT_DIR/scanner-data-utils.py" validate-osv "$stage" --ecosystem npm
  output="$stage/validation.json"
  OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$stage" osv-scanner scan source --data-source=native --offline --offline-vulnerabilities --all-packages --format=json "$fixture" > "$output"
  python3 "$SCRIPT_DIR/scanner-data-utils.py" validate-osv-result "$output"
  rm -f -- "$output"
  chmod -R go-rwx "$stage"
  record_data osv-scanner "$stage" 'https://osv-vulnerabilities.storage.googleapis.com via OSV-Scanner offline database downloader' "$OSV_VERSION" 'Mixed upstream licenses; see https://google.github.io/osv.dev/data/'
  publish_dir "$stage" "$target"
  publish_record osv-scanner
  printf '%s\n' 'OSV-Scanner: base offline não vazia inclui npm e foi validada com package-lock real e scan sem rede.'
}

prepare_retirejs() {
  local target stage fixture output
  target=$(component_root retirejs)
  if component_config_valid retirejs; then printf '%s\n' 'Retire.js: snapshot fixado e proveniência já válidos; sem novo download.'; return; fi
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
  local target stage local_repo_commit
  target=$(component_root semgrep)
  if component_config_valid semgrep; then printf '%s\n' 'Semgrep: regras locais e licença já válidas; sem cópia/download.'; return; fi
  [[ ! -e "$target" ]] || { printf '%s\n' 'Regras Semgrep existentes não passaram na validação; mova-as para backup antes de preparar.' >&2; return 1; }
  new_stage semgrep stage
  install -m 0600 "$ROOT_DIR/rules/semgrep-hom003.yml" "$stage/semgrep-hom003.yml"
  install -m 0600 "$ROOT_DIR/rules/LICENSE-MIT.txt" "$stage/LICENSE-MIT.txt"
  validate_semgrep_rules "$stage/semgrep-hom003.yml"
  chmod -R go-rwx "$stage"
  local_repo_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)
  record_data semgrep "$stage" "COVIL Inspect repository rules/semgrep-hom003.yml@$local_repo_commit (local project source)" "$SEMGREP_VERSION" MIT
  publish_dir "$stage" "$target"
  publish_record semgrep
  printf '%s\n' 'Semgrep: regras locais copiadas e validadas pelo Semgrep sem configuração remota.'
}

prepare_gitleaks() {
  local target stage
  target=$(component_root gitleaks)
  version_is gitleaks "$GITLEAKS_VERSION"
  if validate_existing gitleaks "$target"; then printf '%s\n' 'Gitleaks: regras embutidas e proveniência já registradas; sem aquisição.'; return; fi
  [[ ! -e "$target" ]] || { printf '%s\n' 'Proveniência Gitleaks inválida.' >&2; return 1; }
  new_stage gitleaks stage
  record_data gitleaks "$stage" 'regras embutidas no executável oficial gitleaks' "$GITLEAKS_VERSION" MIT
  publish_dir "$stage" "$target"
  publish_record gitleaks
  printf '%s\n' 'Gitleaks: sem dados externos; versão/licença das regras embutidas registradas.'
}

component_config_valid() {
  local name=$1
  python3 "$SCRIPT_DIR/scanner-data-utils.py" validate-component --home "$DATA_HOME" --component "$name" --full-hash >/dev/null || return 1
  if [[ "$name" == semgrep ]]; then
    validate_semgrep_rules "$(component_root semgrep)/semgrep-hom003.yml"
  fi
}

validate_semgrep_rules() {
  local rules=$1 fixture targets output home
  version_is semgrep "$SEMGREP_VERSION"
  make_empty_fixture fixture
  targets="$fixture/targets"
  home="$fixture/home"
  mkdir -m 0700 "$targets" "$home"
  printf 'const unsafeValue = eval("1 + 1");\n' > "$targets/positive-eval.js"
  printf 'const build = new Function("return 1");\n' > "$targets/positive-function.js"
  printf 'const parsed = JSON.parse("{}")\n' > "$targets/negative.js"
  printf 'export function identity(value: string): string { return value; }\n' > "$targets/negative.ts"
  output="$fixture/validation.json"
  HOME="$home" XDG_CONFIG_HOME="$home/.config" SEMGREP_SETTINGS_FILE="$home/settings.yml" semgrep scan --config="$rules" --metrics=off --disable-version-check --json "$targets" > "$output"
  python3 "$SCRIPT_DIR/scanner-data-utils.py" validate-semgrep-result "$output"
}

persist_config() {
  mkdir -p "$CONFIG_HOME"
  [[ ! -L "$CONFIG_HOME" && $(stat -c '%u' "$CONFIG_HOME") == "$(id -u)" ]] || { printf '%s\n' 'Diretório de configuração local não é seguro ou não pertence ao usuário.' >&2; return 1; }
  chmod 0700 "$CONFIG_HOME"
  local temporary="$CONFIG_FILE.$$"
  work_dirs+=("$temporary")
  {
    printf 'COVIL_INSPECT_DATA_HOME=%s\n' "$DATA_HOME"
    for item in "${all_components[@]}"; do
      if component_config_valid "$item"; then
        python3 "$SCRIPT_DIR/scanner-data-utils.py" contract --home "$DATA_HOME" --component "$item" --field config
      fi
    done
  } > "$temporary"
  chmod 0600 "$temporary"
  mv -f -- "$temporary" "$CONFIG_FILE"
  covil_load_scanner_data_config "$SCRIPT_DIR"
}

covil_exit_code=0
trap 'covil_exit_code=$?; trap - EXIT; if (( ! defer_config_persist )) && ! persist_config; then (( covil_exit_code != 0 )) || covil_exit_code=1; fi; cleanup; exit "$covil_exit_code"' EXIT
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
if (( ! defer_config_persist && ! persist_config_only )); then
  printf 'Configuração local persistida em %s/scanner-data.env (modo 0600).\n' "$CONFIG_HOME"
fi
