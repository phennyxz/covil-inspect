#!/usr/bin/env bash
set -euo pipefail

apply=0
case "$#" in
  0) ;;
  1) case "$1" in --apply) apply=1 ;; --help|-h) printf '%s\n' 'Uso: bash scripts/setup-local.sh [--apply]'; exit 0 ;; *) exit 2 ;; esac ;;
  *) exit 2 ;;
esac
ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$ROOT_DIR"
tools=(clamav yara osv-scanner gitleaks retirejs semgrep)
if (( ! apply )); then
  printf '%s\n' 'Plano: npm ci e build; instalar seis inspetores; preparar bases; instalar aplicativo; diagnosticar.'
  printf '%s\n' 'Requer Node >=22.13, npm, Python 3.12 para Semgrep x86_64, acesso às origens oficiais e sudo autorizado para ferramentas do sistema.'
  printf '%s\n' 'Sem --apply não executa downloads, instalações ou alterações. Nenhuma chamada IA/CA.'
  exit 0
fi
if [[ $(id -u) -eq 0 ]]; then
  printf '%s\n' 'Execute como usuário comum, não com sudo.' >&2
  exit 2
fi
npm ci
npm run build
failed=0
for tool in "${tools[@]}"; do
  if bash scripts/install-dependencies.sh --apply "$tool"; then
    printf 'DEPENDÊNCIA %s: PASS\n' "$tool"
  else
    printf 'DEPENDÊNCIA %s: FAIL\n' "$tool" >&2
    failed=1
  fi
done
if ! bash scripts/prepare-scanner-data.sh --apply all; then failed=1; fi
if (( failed )); then
  printf '%s\n' 'Provisionamento incompleto. Aplicativo anterior preservado; corrija as falhas e repita.' >&2
  exit 1
fi
bash scripts/install-desktop.sh --apply
"$HOME/.local/bin/covil-inspect" diagnose
printf '%s\n' 'Instalação concluída; diagnóstico não substitui inspeção real de homologação.'
