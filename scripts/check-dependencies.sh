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
case "$CHECK_VERSION" in *2.7.1*) printf '%s\n' 'OSV-Scanner: versão compatível com o adaptador';; *) printf '%s\n' 'OSV-Scanner: versão incompatível'; incomplete=1;; esac
check_command Gitleaks gitleaks
case "$CHECK_VERSION" in *8.30.1*) printf '%s\n' 'Gitleaks: versão compatível com o adaptador';; *) printf '%s\n' 'Gitleaks: versão incompatível'; incomplete=1;; esac
check_command Semgrep semgrep
case "$CHECK_VERSION" in *1.187.0*) printf '%s\n' 'Semgrep CE: versão compatível com o adaptador';; *) printf '%s\n' 'Semgrep CE: versão incompatível'; incomplete=1;; esac
if command -v node >/dev/null 2>&1 && [ -r node_modules/retire/lib/cli.js ]; then
  retire_version=$(timeout 10s node node_modules/retire/lib/cli.js --version 2>/dev/null || true)
  if [ "$retire_version" = 6.1.2 ]; then printf 'Retire.js: instalado no lockfile e executável (%s); operacional: não testado\n' "$retire_version"; else printf 'Retire.js: versão incompatível ou consulta falhou (%s)\n' "${retire_version:-indisponível}"; incomplete=1; fi
else printf '%s\n' 'Retire.js: dependência local ausente; operacional: não testado'; incomplete=1; fi
if [ -n "${COVIL_OSV_DB:-}" ] && [ -d "$COVIL_OSV_DB" ] && [ -r "$COVIL_OSV_DB" ]; then printf '%s\n' 'OSV-Scanner: diretório de base configurado e legível; conteúdo, atualidade e compatibilidade não verificados'; else printf '%s\n' 'OSV-Scanner: COVIL_OSV_DB ausente ou inacessível'; incomplete=1; fi
if [ -n "${COVIL_RETIRE_DB:-}" ] && [ -r "$COVIL_RETIRE_DB" ] && [ -f "$COVIL_RETIRE_DB" ]; then printf '%s\n' 'Retire.js: base local configurada e legível; licença, integridade e atualidade não verificadas'; else printf '%s\n' 'Retire.js: COVIL_RETIRE_DB ausente ou inacessível'; incomplete=1; fi
if [ -n "${COVIL_SEMGREP_RULES:-}" ] && [ -r "$COVIL_SEMGREP_RULES" ] && [ -f "$COVIL_SEMGREP_RULES" ]; then printf '%s\n' 'Semgrep: arquivo local de regras legível; licença e validade não verificadas'; else printf '%s\n' 'Semgrep: COVIL_SEMGREP_RULES ausente ou inacessível'; incomplete=1; fi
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
