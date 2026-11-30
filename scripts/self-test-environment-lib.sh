#!/usr/bin/env bash
# Pure helpers shared by the Linux self-test and its regression tests.
# shellcheck disable=SC2034

covil_self_test_has_external_interface() {
  printf '%s\n' "$1" | awk -F: '
    NR > 2 {
      name = $1
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", name)
      if (name != "" && name != "lo") found = 1
    }
    END { exit found ? 0 : 1 }
  '
}

covil_self_test_readonly_probe_passed() {
  local exit_code=$1 output=$2 target=$3
  [[ "$exit_code" == 73 && "$output" == *'SELFTEST_RO_PROBE_STARTED'* && ! -e "$target" ]]
}

covil_self_test_sanitize_error() {
  local message=${1//$'\r'/ } home_token='~'
  message=${message//$'\n'/ }
  if [[ -n ${HOME:-} ]]; then message=${message//"$HOME"/$home_token}; fi
  if [[ -n ${SELFTEST_TEMP_DIR:-} ]]; then message=${message//"$SELFTEST_TEMP_DIR"/<temporary>}; fi
  printf '%s' "$message" | LC_ALL=C tr -cd '\11\12\15\40-\176' | head -c 240
}

covil_self_test_classify_failure() {
  local exit_code=$1 error_text=${2,,}
  if [[ "$error_text" == *'resource temporarily unavailable'* || "$error_text" == *'too many processes'* || "$error_text" == *'cannot allocate memory'* ]]; then
    resource_exhaustion_detected=1
    SELFTEST_FAILURE_CAUSE="esgotamento de recursos: ${uid_task_count:-desconhecido} tarefas/threads do UID; RLIMIT_NPROC=${executor_nproc:-desconhecido}"
  elif [[ "$error_text" == *'permission denied'* || "$error_text" == *'operation not permitted'* || "$error_text" == *'no permissions'* || "$error_text" == *'not permitted'* ]]; then
    permission_failure_detected=1
    if (( ${apparmor_denial_count:-0} > 0 )); then
      SELFTEST_FAILURE_CAUSE='negação de permissões com evento AppArmor recente'
    elif [[ ${apparmor_userns_value:-} == 1 && ${apparmor_profile:-} == *bwrap* ]]; then
      SELFTEST_FAILURE_CAUSE='negação de permissões; AppArmor provável pelo perfil e política observados, sem evento confirmado'
    else
      SELFTEST_FAILURE_CAUSE='negação de permissões; mecanismo causador não confirmado'
    fi
  elif [[ "$error_text" == *'unknown option'* || "$error_text" == *'unrecognized option'* || "$error_text" == *'invalid option'* ]]; then
    SELFTEST_FAILURE_CAUSE='incompatibilidade de opção do executável'
  elif (( exit_code == 124 || exit_code == 137 )); then
    SELFTEST_FAILURE_CAUSE='timeout ou encerramento do comando de diagnóstico'
  elif [[ ${userns_clone_value:-} == 0 || ${max_userns_value:-} == 0 ]]; then
    SELFTEST_FAILURE_CAUSE='restrição de namespaces configurada no kernel'
  elif (( ${external_sandbox_detected:-0} == 1 )); then
    SELFTEST_FAILURE_CAUSE='falha sob sandbox externo; causa interna não determinada'
  else
    SELFTEST_FAILURE_CAUSE="falha do comando (exit $exit_code); causa não atribuída a namespace sem evidência"
  fi
}
