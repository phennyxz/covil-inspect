#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
SEMgrep_LOCK="$ROOT_DIR/requirements/semgrep-py312-linux-x86_64.lock"
SEMgrep_RECORD="$ROOT_DIR/requirements/semgrep-py312-linux-x86_64.lock.json"
apply=0
root_install=0
wheelhouse=
wheelhouse=${COVIL_SEMGREP_WHEELHOUSE:-}
tool=
release_tmp=

usage() {
  printf '%s\n' 'Uso: bash scripts/install-dependencies.sh [--apply] <clamav|yara|osv-scanner|gitleaks|retirejs|semgrep>'
  printf '%s\n' 'Sem --apply, apresenta somente o plano e não baixa nem instala arquivos.'
  printf '%s\n' 'Semgrep: pode usar COVIL_SEMGREP_WHEELHOUSE com wheels previamente obtidos; downloads ocorrem como usuário comum.'
}

if [[ "${1:-}" == '--root-install-semgrep' ]]; then
  root_install=1
  wheelhouse=${2:-}
  tool=semgrep
  if [[ $# -ne 2 || $(id -u) -ne 0 ]]; then usage >&2; exit 1; fi
else
  if [[ "${1:-}" == '--apply' ]]; then apply=1; shift; fi
  if [[ $# -lt 1 || $# -gt 3 ]]; then usage >&2; exit 1; fi
  tool=$1; shift
  if [[ "${1:-}" == '--wheelhouse' && $# -eq 2 ]]; then wheelhouse=$2
  elif [[ $# -ne 0 ]]; then usage >&2; exit 1
  fi
fi
case "$tool" in clamav|yara|osv-scanner|gitleaks|retirejs|semgrep) ;; *) usage >&2; exit 1;; esac
if [[ ! -r /etc/os-release ]]; then printf '%s\n' 'Distribuição não identificada.' >&2; exit 1; fi
# shellcheck disable=SC1091
. /etc/os-release
printf 'Sistema: %s %s; arquitetura: %s; UID: %s\n' "${ID:-unknown}" "${VERSION_ID:-unknown}" "$(uname -m)" "$(id -u)"
if [[ "${ID:-}" != ubuntu && " ${ID_LIKE:-} " != *' ubuntu '* ]]; then printf '%s\n' 'Instalação gerenciada suportada somente em Ubuntu/Xubuntu.' >&2; exit 1; fi

expected=
case "$tool" in
  clamav) expected=1.5.4 ;;
  yara) expected=4.5.0 ;;
  osv-scanner) expected=2.7.1 ;;
  gitleaks) expected=8.30.1 ;;
  retirejs) expected=6.1.2 ;;
  semgrep) expected=1.187.0 ;;
esac

binary_for() {
  case "$1" in
    clamav) printf '%s' /usr/bin/clamscan ;;
    yara) printf '%s' /usr/bin/yara ;;
    osv-scanner|gitleaks|semgrep) printf '/usr/bin/%s' "$1" ;;
    retirejs) printf '%s' "$ROOT_DIR/node_modules/.bin/retire" ;;
  esac
}

version_output() {
  local binary probe_home output
  binary=$(binary_for "$1")
  [[ -x "$binary" ]] || return 1
  case "$1" in
    clamav) "$binary" --version 2>&1 | head -n 1 ;;
    yara) "$binary" --version 2>&1 | head -n 1 ;;
    osv-scanner) "$binary" --version 2>&1 | head -n 2 ;;
    gitleaks) "$binary" version 2>&1 | head -n 1 ;;
    semgrep)
      probe_home=$(mktemp -d "${TMPDIR:-/tmp}/covil-semgrep-version.XXXXXX") || return 1
      if output=$(HOME="$probe_home" XDG_CONFIG_HOME="$probe_home/.config" SEMGREP_SETTINGS_FILE="$probe_home/settings.yml" SEMGREP_SEND_METRICS=off timeout 10s "$binary" scan --disable-version-check --version 2>&1); then
        rm -rf -- "$probe_home"
        printf '%s\n' "${output%%$'\n'*}"
      else
        rm -rf -- "$probe_home"
        return 1
      fi
      ;;
    retirejs) "$binary" --version 2>&1 | head -n 1 ;;
  esac
}

is_compatible() {
  local output
  output=$(version_output "$1") || return 1
  [[ "$output" =~ (^|[^0-9])${expected//./\.}([^0-9]|$) ]]
}

apt_candidate() {
  command -v apt-cache >/dev/null 2>&1 || return 1
  apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/ {print $2; exit}'
}

apt_candidate_matches() {
  [[ "$2" == "$expected"* && "$2" != '(none)' ]]
}

dpkg_owner() {
  command -v dpkg-query >/dev/null 2>&1 || return 1
  dpkg-query -S "$1" 2>/dev/null | head -n 1
}

install_apt_package() {
  local candidate=$1
  if [[ $(id -u) -eq 0 ]]; then apt-get install --no-install-recommends "$tool=$candidate"
  elif command -v sudo >/dev/null 2>&1; then sudo apt-get install --no-install-recommends "$tool=$candidate"
  else printf '%s\n' 'sudo indisponível; execute a instalação como administrador autorizado.' >&2; return 1
  fi
}

release_plan() {
  local arch
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) printf 'Arquitetura %s sem ativo suportado nas releases.\n' "$(uname -m)"; return 2 ;;
  esac
  if [[ "$tool" == osv-scanner ]]; then
    printf 'Fallback oficial: https://github.com/google/osv-scanner/releases/tag/v%s\n' "$expected"
    printf 'Ativo: osv-scanner_linux_%s e osv-scanner_SHA256SUMS; licença Apache-2.0.\n' "$arch"
  else
    local garch
    case "$arch" in amd64) garch=x64 ;; arm64) garch=arm64 ;; esac
    printf 'Fallback oficial: https://github.com/gitleaks/gitleaks/releases/tag/v%s\n' "$expected"
    printf 'Ativo: gitleaks_%s_linux_%s.tar.gz e gitleaks_%s_checksums.txt; licença MIT.\n' "$expected" "$garch" "$expected"
  fi
  printf '%s\n' 'O script baixa como usuário comum, valida o SHA-256 publicado pela release oficial e só então instala em /usr/bin.'
}

install_github_release() {
  local arch asset checksum_url asset_url checksum_file binary owner
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) printf 'Arquitetura não suportada: %s\n' "$(uname -m)" >&2; return 2 ;;
  esac
  if [[ $(id -u) -eq 0 ]]; then printf '%s\n' 'A aquisição da release deve ocorrer como usuário comum; não execute esta ação como root.' >&2; return 1; fi
  if ! command -v curl >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1; then printf '%s\n' 'curl e sha256sum são necessários para aquisição/verificação.' >&2; return 1; fi
  if [[ "$tool" == osv-scanner ]]; then
    asset="osv-scanner_linux_$arch"
    asset_url="https://github.com/google/osv-scanner/releases/download/v$expected/$asset"
    checksum_file=osv-scanner_SHA256SUMS
    checksum_url="https://github.com/google/osv-scanner/releases/download/v$expected/$checksum_file"
  else
    local garch
    case "$arch" in amd64) garch=x64 ;; arm64) garch=arm64 ;; esac
    asset="gitleaks_${expected}_linux_${garch}.tar.gz"
    asset_url="https://github.com/gitleaks/gitleaks/releases/download/v$expected/$asset"
    checksum_file="gitleaks_${expected}_checksums.txt"
    checksum_url="https://github.com/gitleaks/gitleaks/releases/download/v$expected/$checksum_file"
  fi
  local destination
  destination=$(binary_for "$tool")
  owner=$(dpkg_owner "$destination" || true)
  if [[ -n "$owner" ]]; then
    printf 'Conflito: %s pertence a pacote APT (%s); não será substituído pela release.\n' "$destination" "$owner" >&2
    return 2
  fi
  release_tmp=$(mktemp -d "${TMPDIR:-/tmp}/covil-${tool}.XXXXXX")
  trap 'if [[ -n "${release_tmp:-}" ]]; then rm -rf -- "$release_tmp"; fi' EXIT
  chmod 700 "$release_tmp"
  curl --fail --location --proto '=https' --tlsv1.2 --output "$release_tmp/$asset" "$asset_url"
  curl --fail --location --proto '=https' --tlsv1.2 --output "$release_tmp/$checksum_file" "$checksum_url"
  local checksum_digest checksum_count
  checksum_digest=$(awk -v file="$asset" '$2 == file || $2 == "*" file {print $1}' "$release_tmp/$checksum_file")
  checksum_count=$(printf '%s\n' "$checksum_digest" | awk 'NF {count++} END {print count+0}')
  if [[ "$checksum_count" != 1 || ! "$checksum_digest" =~ ^[a-fA-F0-9]{64}$ ]]; then printf '%s\n' 'Arquivo de checksum oficial sem entrada única válida para o ativo.' >&2; return 1; fi
  printf '%s  %s\n' "$checksum_digest" "$asset" | (cd "$release_tmp" && sha256sum --check --status) || { printf '%s\n' 'SHA-256 da release não confere.' >&2; return 1; }
  if [[ "$tool" == gitleaks ]]; then
    tar -tzf "$release_tmp/$asset" | awk '$0 == "gitleaks" {found=1} END {exit !found}' || { printf '%s\n' 'Arquivo da release não contém o executável esperado.' >&2; return 1; }
    tar -xzf "$release_tmp/$asset" -C "$release_tmp" gitleaks
    binary="$release_tmp/gitleaks"
  else
    binary="$release_tmp/$asset"
  fi
  chmod 0755 "$binary"
  if [[ $(id -u) -eq 0 ]]; then install -o root -g root -m 0755 "$binary" "$destination"
  elif command -v sudo >/dev/null 2>&1; then sudo install -o root -g root -m 0755 "$binary" "$destination"
  else printf '%s\n' 'sudo indisponível para instalar o binário verificado em /usr/bin.' >&2; return 1
  fi
  if ! is_compatible "$tool"; then printf '%s\n' 'A versão instalada não corresponde ao adaptador; mantendo instalação como incompatível.' >&2; return 1; fi
  printf 'Instalado %s em %s; SHA-256=' "$tool" "$destination"
  sha256sum "$destination"
}

semgrep_target=/usr/lib/covil-inspect/semgrep-1.187.0
semgrep_wrapper=/usr/bin/semgrep

semgrep_target_protected() {
  [[ -d "$semgrep_target" ]] || return 1
  [[ $(stat -c '%u' "$semgrep_target") == 0 ]] || return 1
  local mode permissions
  mode=$(stat -c '%a' "$semgrep_target"); permissions=$((8#$mode))
  (( (permissions & 0022) == 0 )) || return 1
  ! find "$semgrep_target" -xdev \( -type f -o -type d \) \( ! -uid 0 -o -perm /022 \) -print -quit | grep -q . || return 1
  local link resolved link_owner link_mode link_permissions
  while IFS= read -r -d '' link; do
    resolved=$(realpath -e -- "$link") || return 1
    [[ "$resolved" == /usr/* ]] || return 1
    link_owner=$(stat -Lc '%u' "$link"); link_mode=$(stat -Lc '%a' "$link"); link_permissions=$((8#$link_mode))
    [[ "$link_owner" == 0 ]] && (( (link_permissions & 0022) == 0 )) || return 1
  done < <(find "$semgrep_target" -xdev -type l -print0)
}

semgrep_protected() {
  [[ -d "$semgrep_target" && -x "$semgrep_wrapper" ]] || return 1
  local wrapper_owner wrapper_mode wrapper_permissions
  wrapper_owner=$(stat -c '%u' "$semgrep_wrapper")
  wrapper_mode=$(stat -c '%a' "$semgrep_wrapper")
  wrapper_permissions=$((8#$wrapper_mode))
  [[ "$wrapper_owner" == 0 ]] && (( (wrapper_permissions & 0022) == 0 )) && semgrep_target_protected
}

semgrep_installed_compatible() {
  semgrep_protected || [[ -n "$(dpkg_owner "$semgrep_wrapper" || true)" ]]
}

semgrep_install_as_root() {
  local wheel_dir=$1 target=$semgrep_target wrapper_tmp docs
  [[ $(id -u) -eq 0 ]] || { printf '%s\n' 'Instalação final do Semgrep requer root.' >&2; return 1; }
  [[ -d "$wheel_dir" && -r "$wheel_dir" ]] || { printf '%s\n' 'Wheelhouse ausente ou ilegível.' >&2; return 1; }
  python3 "$SCRIPT_DIR/semgrep-wheelhouse.py" verify --wheelhouse "$wheel_dir"
  if [[ -e "$semgrep_wrapper" ]]; then
    local owner
    owner=$(dpkg_owner "$semgrep_wrapper" || true)
    if [[ -n "$owner" ]]; then printf 'Conflito: %s pertence a pacote APT (%s); não será substituído.\n' "$semgrep_wrapper" "$owner" >&2; return 2; fi
    [[ $(stat -c '%u' "$semgrep_wrapper") == 0 ]] || { printf '%s\n' 'Wrapper preexistente não pertence a root; recusando substituição.' >&2; return 2; }
  fi
  if [[ -e "$target" ]]; then
    semgrep_target_protected || { printf '%s\n' 'Ambiente existente não é root-owned e protegido contra escrita de usuários comuns.' >&2; return 2; }
  fi
  if [[ -e /usr/lib/covil-inspect ]]; then
    [[ $(stat -c '%u' /usr/lib/covil-inspect) == 0 ]] || { printf '%s\n' '/usr/lib/covil-inspect não pertence a root.' >&2; return 2; }
    local parent_mode parent_permissions
    parent_mode=$(stat -c '%a' /usr/lib/covil-inspect); parent_permissions=$((8#$parent_mode))
    (( (parent_permissions & 0022) == 0 )) || { printf '%s\n' '/usr/lib/covil-inspect permite escrita por grupo/outros.' >&2; return 2; }
  else
    install -d -o root -g root -m 0755 /usr/lib/covil-inspect
  fi
  python3.12 -m venv --clear "$target"
  "$target/bin/python" -m pip install --no-index --no-deps --require-hashes --find-links "$wheel_dir" -r "$SEMgrep_LOCK"
  "$target/bin/semgrep" --version | grep -Fx "$expected" >/dev/null || { printf '%s\n' 'Semgrep instalado em versão inesperada.' >&2; return 1; }
  chown -R root:root "$target"
  chmod -R go-w "$target"
  wrapper_tmp=$(mktemp /usr/bin/.semgrep.XXXXXX)
  printf '#!/bin/sh\nexec %s/bin/semgrep "$@"\n' "$target" > "$wrapper_tmp"
  chown root:root "$wrapper_tmp"; chmod 0755 "$wrapper_tmp"
  mv -f -- "$wrapper_tmp" "$semgrep_wrapper"
  docs=/usr/share/doc/covil-inspect/semgrep-1.187.0
  install -d -o root -g root -m 0755 "$docs"
  install -o root -g root -m 0644 "$SEMgrep_LOCK" "$docs/requirements.lock"
  install -o root -g root -m 0644 "$SEMgrep_RECORD" "$docs/provenance.json"
  semgrep_protected || { printf '%s\n' 'A checagem de propriedade/permissões do ambiente Semgrep falhou.' >&2; return 1; }
  printf '%s\n' 'Semgrep CE 1.187.0 instalado offline em ambiente root-owned; wrapper /usr/bin/semgrep verificado.'
}

if is_compatible "$tool"; then
  if [[ "$tool" != semgrep ]] || semgrep_installed_compatible; then
    printf '%s já está instalado na versão compatível %s; nenhuma alteração necessária.\n' "$tool" "$expected"
    exit 0
  fi
fi

if [[ "$tool" == semgrep ]]; then
  printf 'Ferramenta: Semgrep CE %s; alvo: %s; lock: %s\n' "$expected" "$semgrep_target" "${SEMgrep_LOCK#"$ROOT_DIR"/}"
  printf '%s\n' 'Python 3.12, Linux x86_64; 67 wheels transitivos bloqueados por versões e SHA-256 PyPI.'
  printf '%s\n' 'Downloads/verificação PyPI como usuário comum; instalação offline via --no-index --require-hashes em venv root-owned e wrapper controlado.'
  if [[ "$apply" -eq 0 && "$root_install" -eq 0 ]]; then printf '%s\n' 'Plano apenas. Para aplicar: bash scripts/install-dependencies.sh --apply semgrep'; exit 0; fi
  if [[ "$root_install" -eq 1 ]]; then semgrep_install_as_root "$wheelhouse"; exit; fi
  [[ $(id -u) -ne 0 ]] || { printf '%s\n' 'Execute como usuário comum; o instalador solicita sudo somente para a etapa offline em /usr.' >&2; exit 2; }
  [[ $(uname -m) == x86_64 ]] || { printf '%s\n' 'Semgrep lock disponível somente para Linux x86_64.' >&2; exit 2; }
  python3.12 --version | grep -Eq '^Python 3\.12\.' || { printf '%s\n' 'Python 3.12 indisponível.' >&2; exit 2; }
  if [[ -e "$semgrep_wrapper" ]] && ! is_compatible semgrep; then
    owner=$(dpkg_owner "$semgrep_wrapper" || true)
    [[ -z "$owner" ]] || { printf 'Conflito: %s pertence a pacote APT (%s); remova/atualize-o manualmente antes.\n' "$semgrep_wrapper" "$owner" >&2; exit 2; }
  fi
  local_wheelhouse=0
  if [[ -z "$wheelhouse" ]]; then
    wheelhouse=$(mktemp -d "${TMPDIR:-/tmp}/covil-semgrep-wheels.XXXXXX")
    chmod 0700 "$wheelhouse"
    local_wheelhouse=1
    trap 'if [[ "$local_wheelhouse" == 1 ]]; then rm -rf -- "$wheelhouse"; fi' EXIT
    python3 "$SCRIPT_DIR/semgrep-wheelhouse.py" download --wheelhouse "$wheelhouse"
  else
    python3 "$SCRIPT_DIR/semgrep-wheelhouse.py" verify --wheelhouse "$wheelhouse" --pypi
  fi
  python3 "$SCRIPT_DIR/semgrep-wheelhouse.py" verify --wheelhouse "$wheelhouse"
  if [[ $(id -u) -eq 0 ]]; then semgrep_install_as_root "$wheelhouse"
  elif command -v sudo >/dev/null 2>&1; then sudo -- bash "$SCRIPT_DIR/install-dependencies.sh" --root-install-semgrep "$wheelhouse"
  else printf '%s\n' 'sudo indisponível; wheels foram verificados como usuário comum, mas a instalação em /usr requer administração.' >&2; exit 1
  fi
  exit 0
fi

printf 'Ferramenta: %s; versão fixada pelo adaptador: %s\n' "$tool" "$expected"
case "$tool" in
  clamav|yara|osv-scanner|gitleaks)
    if ! command -v apt-cache >/dev/null 2>&1 || ! command -v apt-get >/dev/null 2>&1; then printf '%s\n' 'APT indisponível; nenhuma alteração possível.' >&2; exit 2; fi
    candidate=$(apt_candidate "$tool" || true)
    printf 'Candidato APT: %s (APT tem prioridade quando a versão fixada está disponível).\n' "${candidate:-indisponível}"
    if apt_candidate_matches "$tool" "$candidate"; then
      printf 'Plano APT: instalar %s=%s usando repositório e assinaturas já configurados.\n' "$tool" "$candidate"
      if [[ "$apply" -eq 0 ]]; then printf 'Plano apenas. Para aplicar explicitamente: bash scripts/install-dependencies.sh --apply %s\n' "$tool"; exit 0; fi
      install_apt_package "$candidate"
      is_compatible "$tool" || { printf '%s\n' 'Versão instalada não corresponde à versão do adaptador.' >&2; exit 1; }
      exit 0
    fi
    if [[ "$tool" == osv-scanner || "$tool" == gitleaks ]]; then
      printf 'Candidato APT incompatível (%s); ' "${candidate:-indisponível}"
      release_plan
      if [[ "$apply" -eq 0 ]]; then printf 'Plano apenas. Para aplicar explicitamente: bash scripts/install-dependencies.sh --apply %s\n' "$tool"; exit 0; fi
      install_github_release
      exit 0
    fi
    printf 'Candidato ausente/incompatível (%s); instalação recusada sem alterar fontes APT.\n' "${candidate:-indisponível}" >&2
    exit 2
    ;;
  retirejs)
    printf '%s\n' 'Retire.js 6.1.2 é dependência npm fixa do projeto; aplicação usa npm ci --ignore-scripts no checkout.'
    if [[ "$apply" -eq 1 ]]; then (cd "$ROOT_DIR" && npm ci --ignore-scripts); fi
    [[ "$apply" -eq 1 ]] || printf '%s\n' 'Nenhuma instalação foi executada.'
    ;;
esac
