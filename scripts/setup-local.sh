#!/usr/bin/env bash
set -euo pipefail

apply=1
assisted=0
keep_old=0
for arg in "$@"; do
  case "$arg" in
    --apply) ;;
    --plan) apply=0 ;;
    --assist) assisted=1 ;;
    --keep-old) keep_old=1 ;;
    --help|-h) printf '%s\n' 'Uso: bash scripts/setup-local.sh [--plan|--assist] [--keep-old]'; exit 0 ;;
    *) printf 'Opção inválida: %s\n' "$arg" >&2; exit 2 ;;
  esac
done
if (( assisted && ! apply )); then printf '%s\n' '--plan e --assist são incompatíveis.' >&2; exit 2; fi
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$ROOT_DIR"
tools=(clamav yara osv-scanner gitleaks retirejs semgrep)
if (( assisted )); then
  if [[ ! -t 0 || ! -t 1 ]]; then printf '%s\n' 'Modo assistido requer terminal interativo.' >&2; exit 2; fi
  printf '%s\n' 'COVIL Inspect — instalação assistida' 'Etapas: dependências npm, build, seis scanners, bases locais, aplicativo e diagnóstico.' 'Configurações e histórico existentes serão preservados. Pode solicitar sudo. Não configura IA/CA.'
  read -r -p 'Prosseguir com a instalação? [s/N] ' answer
  case "$answer" in s|S|sim|SIM) apply=1 ;; *) printf '%s\n' 'Instalação cancelada.'; exit 0 ;; esac
fi
if (( ! apply )); then
  printf '%s\n' 'Plano: npm ci e build; instalar seis inspetores; preparar bases; instalar aplicativo; diagnosticar.'
  printf '%s\n' 'Requer Node >=22.13, npm, Python 3.12 para Semgrep x86_64, acesso às origens oficiais e sudo autorizado para ferramentas do sistema.'
  printf '%s\n' '--plan não executa downloads, instalações ou alterações. Nenhuma chamada IA/CA.'
  exit 0
fi
if [[ $(id -u) -eq 0 ]]; then
  printf '%s\n' 'Execute como usuário comum, não com sudo.' >&2
  exit 2
fi
printf '%s\n' '[1/5] Dependências npm e build'
npm ci --ignore-scripts
npm run build
printf '%s\n' '[2/5] Inspetores'
failed=0
for tool in "${tools[@]}"; do
  if bash scripts/install-dependencies.sh --apply "$tool"; then
    printf 'DEPENDÊNCIA %s: PASS\n' "$tool"
  else
    printf 'DEPENDÊNCIA %s: FAIL\n' "$tool" >&2
    failed=1
  fi
done
printf '%s\n' '[3/5] Bases locais'
if ! bash scripts/prepare-scanner-data.sh --apply all; then failed=1; fi
if (( failed )); then
  printf '%s\n' 'Provisionamento incompleto. Aplicativo anterior preservado; corrija as falhas e repita.' >&2
  exit 1
fi
printf '%s\n' '[4/5] Aplicativo'
desktop_args=()
if (( keep_old )); then desktop_args+=(--keep-old); fi
bash scripts/install-desktop.sh "${desktop_args[@]}"
printf '%s\n' '[5/5] Diagnóstico'
"$HOME/.local/bin/covil-inspect" diagnose
printf '%s\n' 'Instalação concluída; diagnóstico não substitui inspeção real de homologação.'
