#!/usr/bin/env bash
set -u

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

check_command() {
  local name=$1 binary=$2 version
  CHECK_VERSION=
  if ! command -v "$binary" >/dev/null 2>&1; then printf '%s: ausente; operacional: não testado\n' "$name"; incomplete=1; return; fi
  if version=$(timeout 10s "$binary" --version 2>/dev/null | head -n 1) && [ -n "$version" ]; then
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
if [ -r /var/lib/clamav/main.cvd ] && [ -r /var/lib/clamav/daily.cvd ] && [ -r /etc/clamav/certs/clamav.crt ]; then
  printf 'ClamAV: bases e certificados encontrados; mtime daily: %s; atualidade/autenticidade e inspeção operacional não verificadas\n' "$(stat -c %y /var/lib/clamav/daily.cvd 2>/dev/null || printf indisponível)"
else printf '%s\n' 'ClamAV: bases ou certificados ausentes/inacessíveis'; incomplete=1; fi
check_command YARA yara
if [ "$CHECK_VERSION" = '4.5.0' ]; then printf '%s\n' 'YARA: versão correspondente ao adaptador experimental'; else printf '%s\n' 'YARA: versão não suportada pelo adaptador atual'; incomplete=1; fi
if [ -n "${COVIL_YARA_RULES:-}" ] && [ -r "${COVIL_YARA_RULES}" ] && [ -f "${COVIL_YARA_RULES}" ]; then printf '%s\n' 'YARA: arquivo de regras legível; licença e operação não verificadas'; else printf '%s\n' 'YARA: regras não configuradas ou inacessíveis'; incomplete=1; fi
check_command OSV-Scanner osv-scanner
check_command Gitleaks gitleaks
check_command Retire.js retire
check_command Semgrep semgrep
check_command bubblewrap bwrap
check_command prlimit prlimit
printf '%s\n' 'Demais bases, licenças, isolamento de namespaces e permissões de armazenamento: não verificados.'
printf '%s\n' 'Nenhuma inspeção de fixture foi executada; instalado/configurado não significa operacional.'
exit "$((incomplete * 2))"
