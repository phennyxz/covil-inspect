#!/usr/bin/env bash
set -u

usage() { printf '%s\n' 'Uso: bash scripts/install-dependencies.sh [--apply] clamav|yara' 'Sem --apply, apresenta somente o plano; não instala ou altera o sistema.'; }
apply=0
if [ "${1:-}" = '--apply' ]; then apply=1; shift; fi
if [ "$#" -ne 1 ] || { [ "$1" != 'clamav' ] && [ "$1" != 'yara' ]; }; then usage; exit 1; fi
tool=$1
if [ ! -r /etc/os-release ]; then printf '%s\n' 'Distribuição não identificada.' >&2; exit 1; fi
# shellcheck disable=SC1091
. /etc/os-release
printf 'Sistema: %s %s; arquitetura: %s; UID: %s\n' "${ID:-unknown}" "${VERSION_ID:-unknown}" "$(uname -m)" "$(id -u)"
if [ "${ID:-}" != ubuntu ] && [[ " ${ID_LIKE:-} " != *' ubuntu '* ]]; then printf '%s\n' 'Instalação automática suportada somente em Ubuntu/Xubuntu.' >&2; exit 1; fi
if ! command -v apt-cache >/dev/null 2>&1 || ! command -v apt-get >/dev/null 2>&1; then printf '%s\n' 'APT indisponível.' >&2; exit 1; fi
candidate=$(apt-cache policy "$tool" | awk '/Candidate:/ {print $2; exit}')
printf 'Plano: instalar %s via APT, versão candidata %s; APT verifica assinaturas dos repositórios configurados.\n' "$tool" "${candidate:-indisponível}"
if [ "$tool" = clamav ]; then printf '%s\n' 'Aviso: o adaptador experimental usa 1.5.4; a série já possui patch 1.5.5, ainda não validado pelo projeto.'; fi
if [ "$tool" = yara ]; then printf '%s\n' 'Aviso: 4.5.0 é experimental neste projeto; versões posteriores incluem correções ainda não validadas aqui.'; fi
printf '%s\n' 'A aplicação exige privilégios administrativos. O pacote pode instalar dependências, arquivos de configuração e serviços gerenciados pelo APT; bases, certificados e demais ferramentas exigem configuração separada.'
case "$tool:$candidate" in clamav:1.5.4|clamav:1.5.4[-+~.:]*|yara:4.5.0|yara:4.5.0[-+~.:]*) ;; *) printf '%s\n' 'Candidato não corresponde à versão suportada; nenhuma alteração será feita.'; exit 2;; esac
if [ "$apply" -eq 0 ]; then printf 'Plano apenas. Para aplicar explicitamente: bash scripts/install-dependencies.sh --apply %s\n' "$tool"; exit 0; fi
if [ "$(id -u)" -eq 0 ]; then exec apt-get install --no-install-recommends "$tool=$candidate"; fi
if ! command -v sudo >/dev/null 2>&1; then printf '%s\n' 'sudo indisponível; execute como administrador autorizado.' >&2; exit 1; fi
exec sudo apt-get install --no-install-recommends "$tool=$candidate"
