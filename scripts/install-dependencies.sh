#!/usr/bin/env bash
set -u

usage() {
  printf '%s\n' 'Uso: bash scripts/install-dependencies.sh [--apply] clamav|yara|osv-scanner|gitleaks|retirejs|semgrep'
  printf '%s\n' 'Sem --apply, somente apresenta plano. Aplicação requer autorização explícita e pode exigir privilégios.'
}
apply=0
if [ "${1:-}" = '--apply' ]; then apply=1; shift; fi
if [ "$#" -ne 1 ]; then usage; exit 1; fi
tool=$1
case "$tool" in clamav|yara|osv-scanner|gitleaks|retirejs|semgrep) ;; *) usage; exit 1;; esac
if [ ! -r /etc/os-release ]; then printf '%s\n' 'Distribuição não identificada.' >&2; exit 1; fi
# shellcheck disable=SC1091
. /etc/os-release
printf 'Sistema: %s %s; arquitetura: %s; UID: %s\n' "${ID:-unknown}" "${VERSION_ID:-unknown}" "$(uname -m)" "$(id -u)"
if [ "${ID:-}" != ubuntu ] && [[ " ${ID_LIKE:-} " != *' ubuntu '* ]]; then printf '%s\n' 'Instalação gerenciada suportada somente em Ubuntu/Xubuntu.' >&2; exit 1; fi

expected=
case "$tool" in
  clamav) expected=1.5.4 ;;
  yara) expected=4.5.0 ;;
  osv-scanner) expected=2.7.1 ;;
  gitleaks) expected=8.30.1 ;;
  retirejs) expected=6.1.2 ;;
  semgrep) expected=1.187.0 ;;
esac
printf 'Ferramenta: %s; versão fixada pelo adaptador: %s\n' "$tool" "$expected"
case "$tool" in
  clamav|yara|osv-scanner|gitleaks)
    if ! command -v apt-cache >/dev/null 2>&1 || ! command -v apt-get >/dev/null 2>&1; then printf '%s\n' 'APT indisponível; nenhuma alteração possível.' >&2; exit 2; fi
    candidate=$(apt-cache policy "$tool" | awk '/Candidate:/ {print $2; exit}')
    printf 'Plano: consultar o pacote APT %s (candidato %s); assinaturas dependem dos repositórios já configurados pelo administrador.\n' "$tool" "${candidate:-indisponível}"
    case "$tool:$candidate" in
      clamav:1.5.4|clamav:1.5.4[-+~.:]*|yara:4.5.0|yara:4.5.0[-+~.:]*|osv-scanner:2.7.1|osv-scanner:2.7.1[-+~.:]*|gitleaks:8.30.1|gitleaks:8.30.1[-+~.:]*) ;;
      *) printf '%s\n' 'Candidato indisponível ou diferente da versão fixada. O script não baixa binários nem altera fontes APT.'; exit 2;;
    esac
    ;;
  retirejs)
    printf '%s\n' 'Retire.js 6.1.2 é dependência npm fixa do projeto; a instalação reproduzível usa npm ci --ignore-scripts no diretório do checkout.'
    if [ "$apply" -eq 1 ]; then exec npm ci --ignore-scripts; fi
    printf '%s\n' 'Nenhuma instalação foi executada.'; exit 0
    ;;
  semgrep)
    printf '%s\n' 'Semgrep CE requer ambiente Python isolado e regras locais licenciadas. O projeto não fixa um artefato binário verificável para instalação automática.'
    printf '%s\n' 'Instalação automática indisponível: obtenha o artefato oficial verificado e confirme a licença antes de configurar /usr/bin/semgrep.'
    exit 2
    ;;
esac
printf '%s\n' 'A aplicação APT pode requerer privilégios e instalar dependências, configurações ou serviços. O Inspect não instala/atualiza bases, regras, certificados nem altera PATH.'
if [ "$apply" -eq 0 ]; then printf 'Plano apenas. Para aplicar explicitamente: bash scripts/install-dependencies.sh --apply %s\n' "$tool"; exit 0; fi
if [ "$(id -u)" -eq 0 ]; then exec apt-get install --no-install-recommends "$tool=$candidate"; fi
if ! command -v sudo >/dev/null 2>&1; then printf '%s\n' 'sudo indisponível; execute como administrador autorizado.' >&2; exit 1; fi
exec sudo apt-get install --no-install-recommends "$tool=$candidate"
