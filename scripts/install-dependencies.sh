#!/usr/bin/env bash
set -u

usage() { printf '%s\n' 'Uso: bash scripts/install-dependencies.sh [--apply] clamav' 'Sem --apply, apresenta somente o plano; não instala ou altera o sistema.'; }
apply=0
if [ "${1:-}" = '--apply' ]; then apply=1; shift; fi
if [ "$#" -ne 1 ] || [ "$1" != 'clamav' ]; then usage; exit 1; fi
if [ ! -r /etc/os-release ]; then printf '%s\n' 'Distribuição não identificada.' >&2; exit 1; fi
# shellcheck disable=SC1091
. /etc/os-release
printf 'Sistema: %s %s; arquitetura: %s; UID: %s\n' "${ID:-unknown}" "${VERSION_ID:-unknown}" "$(uname -m)" "$(id -u)"
if [ "${ID:-}" != ubuntu ] && [[ " ${ID_LIKE:-} " != *' ubuntu '* ]]; then printf '%s\n' 'Instalação automática suportada somente em Ubuntu/Xubuntu.' >&2; exit 1; fi
if ! command -v apt-cache >/dev/null 2>&1 || ! command -v apt-get >/dev/null 2>&1; then printf '%s\n' 'APT indisponível.' >&2; exit 1; fi
candidate=$(apt-cache policy clamav | awk '/Candidate:/ {print $2; exit}')
printf 'Plano: instalar clamav via APT, versão candidata %s; APT verifica assinaturas dos repositórios configurados.\n' "${candidate:-indisponível}"
printf '%s\n' 'Aviso: o adaptador experimental usa 1.5.4; a série já possui patch 1.5.5, ainda não validado pelo projeto.'
printf '%s\n' 'A aplicação exige privilégios administrativos. O pacote pode instalar dependências, arquivos de configuração e serviços gerenciados pelo APT; bases, certificados e demais ferramentas exigem configuração separada.'
case "$candidate" in 1.5.4|1.5.4[-+~.:]*) ;; *) printf '%s\n' 'Candidato não corresponde à versão suportada 1.5.4; nenhuma alteração será feita.'; exit 2;; esac
if [ "$apply" -eq 0 ]; then printf '%s\n' 'Plano apenas. Para aplicar explicitamente: bash scripts/install-dependencies.sh --apply clamav'; exit 0; fi
if [ "$(id -u)" -eq 0 ]; then exec apt-get install --no-install-recommends "clamav=$candidate"; fi
if ! command -v sudo >/dev/null 2>&1; then printf '%s\n' 'sudo indisponível; execute como administrador autorizado.' >&2; exit 1; fi
exec sudo apt-get install --no-install-recommends "clamav=$candidate"
