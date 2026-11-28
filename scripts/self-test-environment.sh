#!/usr/bin/env bash
# Read-only, unprivileged diagnostics for the local HOM-003 Bubblewrap executor.
set -u -o pipefail
umask 077
export LC_ALL=C

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/self-test-environment-lib.sh
source "$script_dir/self-test-environment-lib.sh"

failures=0
skips=0
resource_exhaustion_detected=0
permission_failure_detected=0
SELFTEST_FAILURE_CAUSE='diagnóstico inconclusivo'
work_dir=
result_code=0
result_output=
result_error=
bwrap_path=
prlimit_path=

report() {
  local status=$1 check=$2 reason=$3
  printf '[%s] %s — %s\n' "$status" "$check" "$reason"
  case "$status" in FAIL) failures=$((failures + 1));; SKIP) skips=$((skips + 1));; esac
}

capture() {
  if [[ -z "$work_dir" || ! -d "$work_dir" ]]; then
    result_code=125
    result_output=
    result_error='diretório temporário indisponível para capturar a saída'
    return
  fi
  local stdout_file="$work_dir/stdout" stderr_file="$work_dir/stderr"
  "$@" >"$stdout_file" 2>"$stderr_file"
  result_code=$?
  result_output=$(<"$stdout_file")
  result_error=$(<"$stderr_file")
}

apparmor_denials_accessible() {
  command -v journalctl >/dev/null 2>&1 || return 1
  timeout 5s journalctl -k -n 1 --no-pager >/dev/null 2>&1
}

report_command_failure() {
  local check=$1 detail=$2 native_error raw_error=$result_error
  covil_self_test_classify_failure "$result_code" "$result_error"
  [[ -n "$raw_error" ]] || raw_error=$result_output
  native_error=$(covil_self_test_sanitize_error "$raw_error")
  [[ -n "$native_error" ]] || native_error='nenhuma mensagem nativa capturada'
  report FAIL "$check" "exit_code=$result_code; causa=$SELFTEST_FAILURE_CAUSE; erro=$native_error; $detail"
}

report_assertion_failure() {
  local check=$1 detail=$2 native_error
  native_error=$(covil_self_test_sanitize_error "$result_error")
  [[ -n "$native_error" ]] || native_error='nenhuma mensagem stderr capturada'
  report FAIL "$check" "exit_code=$result_code; erro=$native_error; $detail"
}

cleanup_workdir() {
  if [[ -n "$work_dir" && -d "$work_dir" ]]; then
    rm -rf -- "$work_dir"
  fi
  if [[ -n "$work_dir" && ! -e "$work_dir" ]]; then
    report PASS 'limpeza de recursos temporários' 'diretório e fixtures privados removidos'
    work_dir=
  elif [[ -n "$work_dir" ]]; then
    report FAIL 'limpeza de recursos temporários' 'não foi possível confirmar a remoção do diretório temporário'
  fi
}

trap cleanup_workdir EXIT HUP INT TERM
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

printf '%s\n' 'Autodiagnóstico local HOM-003 (somente leitura; sem sudo, instalações, rede ou execução de conteúdo VLG)'

if [[ -r /etc/os-release ]]; then
  # /etc/os-release is the operating-system supplied identification file.
  # shellcheck disable=SC1091
  . /etc/os-release
  report PASS 'distribuição' "${ID:-desconhecida} ${VERSION_ID:-desconhecida}"
else
  report SKIP 'distribuição' '/etc/os-release não está disponível'
fi
report PASS 'kernel e arquitetura' "$(uname -srm 2>/dev/null || printf 'não identificados')"

uid=$(id -u 2>/dev/null || printf 'desconhecido')
gid=$(id -g 2>/dev/null || printf 'desconhecido')
groups=$(id -G 2>/dev/null || printf 'desconhecidos')
if [[ "$uid" != 0 && "$uid" != desconhecido ]]; then
  report PASS 'identidade e privilégios' "uid=$uid gid=$gid grupos numéricos=$groups; execução sem root"
else
  report FAIL 'identidade e privilégios' "uid=$uid gid=$gid grupos numéricos=$groups; execute como usuário comum"
fi
if command -v mktemp >/dev/null 2>&1 && work_dir=$(mktemp -d "${TMPDIR:-/tmp}/covil-self-test.XXXXXX" 2>/dev/null); then
  SELFTEST_TEMP_DIR=$work_dir
  chmod 700 "$work_dir" 2>/dev/null || true
else
  work_dir=
  report FAIL 'diretório temporário privado' 'mktemp não conseguiu criar um diretório temporário'
fi

terminal_type='sem terminal interativo'
[[ -t 0 && -t 1 ]] && terminal_type='terminal interativo'
container_type=
vm_type=
if command -v systemd-detect-virt >/dev/null 2>&1; then
  container_type=$(systemd-detect-virt --container 2>/dev/null || true)
  vm_type=$(systemd-detect-virt --vm 2>/dev/null || true)
fi
if [[ -n "$container_type" && "$container_type" != none ]]; then
  execution_type="container ($container_type)"
elif [[ -e /.dockerenv || -e /run/.containerenv ]] || { [[ -r /proc/1/cgroup ]] && grep -Eqi 'docker|containerd|kubepods|libpod|lxc' /proc/1/cgroup; }; then
  execution_type='container (marcador local identificado)'
elif [[ -n "$vm_type" && "$vm_type" != none ]]; then
  execution_type="máquina virtual ($vm_type)"
else
  execution_type='host; nenhum container/VM identificável'
fi
report PASS 'terminal e ambiente de execução' "$terminal_type; $execution_type"

apparmor_profile=
if [[ -r /proc/self/attr/current ]]; then
  IFS= read -r apparmor_profile </proc/self/attr/current || true
  apparmor_profile=${apparmor_profile//$'\n'/ }
  apparmor_profile=${apparmor_profile:0:180}
  report PASS 'perfil AppArmor do processo' "${apparmor_profile:-vazio}"
else
  report SKIP 'perfil AppArmor do processo' '/proc/self/attr/current não está acessível'
fi
external_sandbox_detected=0
if { [[ -n "$container_type" && "$container_type" != none ]] || { [[ -r /proc/1/cgroup ]] && grep -Eqi 'codex|sandbox|docker|containerd|kubepods|libpod|lxc' /proc/1/cgroup; }; }; then
  external_sandbox_detected=1
  report PASS 'sandbox externo identificável' 'marcador de cgroup indica confinamento externo'
else
  report SKIP 'sandbox externo identificável' 'o perfil AppArmor é reportado separadamente; não há marcador adicional que identifique Codex/container externo'
fi

user_process_limit=$(ulimit -Hu 2>/dev/null || ulimit -u 2>/dev/null || printf 'desconhecido')
user_cpu_limit=$(ulimit -Ht 2>/dev/null || ulimit -t 2>/dev/null || printf 'desconhecido')
user_memory_limit_kib=$(ulimit -Hv 2>/dev/null || ulimit -v 2>/dev/null || printf 'desconhecido')
executor_nproc=${COVIL_EXECUTOR_NPROC:-2048}
if [[ ! "$executor_nproc" =~ ^[0-9]{1,4}$ ]] || (( 10#$executor_nproc < 512 || 10#$executor_nproc > 8192 )); then
  report FAIL 'configuração RLIMIT_NPROC do executor' 'COVIL_EXECUTOR_NPROC deve ser inteiro entre 512 e 8192'
  executor_nproc=2048
elif [[ "$user_process_limit" =~ ^[0-9]+$ ]] && (( 10#$executor_nproc > user_process_limit )); then
  report FAIL 'configuração RLIMIT_NPROC do executor' "valor=$executor_nproc excede o limite hard herdado=$user_process_limit"
else
  report PASS 'configuração RLIMIT_NPROC do executor' "valor=$executor_nproc (padrão 2048; intervalo permitido 512–8192)"
fi
uid_task_count=desconhecido
if command -v ps >/dev/null 2>&1; then
  uid_task_count=$(ps -eLo ruid= 2>/dev/null | awk -v uid="$uid" '$1 == uid { n++ } END { print n + 0 }')
fi
if [[ "$uid_task_count" =~ ^[0-9]+$ ]]; then
  if (( uid_task_count >= 10#$executor_nproc )); then
    resource_exhaustion_detected=1
    report FAIL 'processos e threads atuais do UID' "$uid_task_count tarefas/threads; atinge ou excede RLIMIT_NPROC=$executor_nproc"
  else
    report PASS 'processos e threads atuais do UID' "$uid_task_count tarefas/threads; RLIMIT_NPROC é compartilhado pelo UID, não reservado ao scanner"
  fi
else
  report SKIP 'processos e threads atuais do UID' 'ps não permitiu contar tarefas por UID real'
fi
if [[ "$user_process_limit" == unlimited || "$user_process_limit" =~ ^[0-9]+$ ]]; then
  report PASS 'limite hard de processos do usuário' "RLIMIT_NPROC herdado=$user_process_limit; tarefas existentes também consomem esse limite"
else
  report SKIP 'limite hard de processos do usuário' 'limite máximo não pôde ser lido'
fi
if [[ "$user_cpu_limit" =~ ^[0-9]+$ ]] && (( user_cpu_limit < 120 )); then
  report FAIL 'limite de CPU do usuário' "RLIMIT_CPU máximo=$user_cpu_limit s, abaixo dos 120 s do executor"
elif [[ "$user_cpu_limit" == unlimited || "$user_cpu_limit" =~ ^[0-9]+$ ]]; then
  report PASS 'limite de CPU do usuário' "limite máximo=$user_cpu_limit s"
else
  report SKIP 'limite de CPU do usuário' 'limite máximo não pôde ser lido'
fi
if [[ "$user_memory_limit_kib" =~ ^[0-9]+$ ]] && (( user_memory_limit_kib < 2097152 )); then
  report FAIL 'limite de memória virtual do usuário' "RLIMIT_AS máximo=$user_memory_limit_kib KiB, abaixo dos 2 GiB do executor"
elif [[ "$user_memory_limit_kib" == unlimited || "$user_memory_limit_kib" =~ ^[0-9]+$ ]]; then
  report PASS 'limite de memória virtual do usuário' "limite máximo=$user_memory_limit_kib KiB"
else
  report SKIP 'limite de memória virtual do usuário' 'limite máximo não pôde ser lido'
fi

read_kernel_value() {
  local name=$1 file=$2 value
  if [[ -r "$file" ]]; then
    IFS= read -r value <"$file" || true
    printf -v "$name" '%s' "$value"
    report PASS "configuração kernel $name" "$value"
  else
    printf -v "$name" '%s' ''
    report SKIP "configuração kernel $name" 'parâmetro não exposto por este kernel/ambiente'
  fi
}
read_kernel_value userns_clone_value /proc/sys/kernel/unprivileged_userns_clone
read_kernel_value max_userns_value /proc/sys/user/max_user_namespaces
read_kernel_value apparmor_userns_value /proc/sys/kernel/apparmor_restrict_unprivileged_userns
read_kernel_value apparmor_unconfined_value /proc/sys/kernel/apparmor_restrict_unprivileged_unconfined
if [[ -n "$max_userns_value" && "$max_userns_value" =~ ^[0-9]+$ && "$max_userns_value" == 0 ]]; then
  report FAIL 'quota kernel de user namespaces' 'user.max_user_namespaces está em zero'
fi
if [[ "$userns_clone_value" == 0 ]]; then
  report FAIL 'política kernel de user namespaces' 'kernel.unprivileged_userns_clone está desabilitado'
fi

bwrap_path=$(command -v bwrap 2>/dev/null || true)
prlimit_path=$(command -v prlimit 2>/dev/null || true)
if [[ -n "$bwrap_path" ]]; then
  capture "$bwrap_path" --version
  if (( result_code == 0 )); then report PASS 'Bubblewrap instalado' "${result_output:0:100} ($bwrap_path)"; else report_command_failure 'Bubblewrap instalado' 'a consulta de versão falhou'; fi
  if [[ "$bwrap_path" == /usr/bin/bwrap ]]; then report PASS 'caminho do Bubblewrap do executor' '/usr/bin/bwrap disponível'; else report FAIL 'caminho do Bubblewrap do executor' "encontrado em $bwrap_path; HOM-003 fixa /usr/bin/bwrap"; fi
else
  report FAIL 'Bubblewrap instalado' 'dependência ausente; testes que a exigem serão skipped'
fi
if [[ -n "$prlimit_path" ]]; then
  capture "$prlimit_path" --version
  if (( result_code == 0 )); then report PASS 'prlimit instalado' "${result_output:0:120} ($prlimit_path)"; else report_command_failure 'prlimit instalado' 'a consulta de versão falhou'; fi
  if [[ "$prlimit_path" == /usr/bin/prlimit ]]; then report PASS 'caminho do prlimit do executor' '/usr/bin/prlimit disponível'; else report FAIL 'caminho do prlimit do executor' "encontrado em $prlimit_path; HOM-003 fixa /usr/bin/prlimit"; fi
else
  report FAIL 'prlimit instalado' 'dependência ausente; teste de limites será skipped'
fi

if (( uid == 0 )); then
  report SKIP 'fixture inofensiva' 'testes do sandbox são pulados quando o script está como root'
  report SKIP 'user namespace isolado' 'execute como usuário comum para testar namespaces'
  report SKIP 'network namespace isolado' 'execute como usuário comum para testar namespaces'
  report SKIP 'mount namespace isolado' 'execute como usuário comum para testar namespaces'
  report SKIP 'execução mínima Bubblewrap' 'execute como usuário comum para testar o sandbox'
  report SKIP 'opções do executor HOM-003' 'execute como usuário comum para testar as opções do executor'
  report SKIP 'montagem somente para leitura' 'execute como usuário comum para testar mounts'
  report SKIP 'limites de processos e recursos' 'execute como usuário comum para testar limites confinados'
  report SKIP 'isolamento de rede efetivo' 'execute como usuário comum para testar a rede do sandbox'
  apparmor_denial_count=0
else
  if ! command -v timeout >/dev/null 2>&1 || ! command -v mktemp >/dev/null 2>&1 || ! command -v rm >/dev/null 2>&1; then
    report FAIL 'utilitários do autodiagnóstico' 'timeout, mktemp ou rm ausente'
  elif [[ -n "$work_dir" && -d "$work_dir" ]]; then
    if mkdir -m 700 "$work_dir/fixture" 2>/dev/null && printf '%s\n' 'COVIL Inspect harmless sandbox fixture' >"$work_dir/fixture/read-only-probe.txt" && chmod 400 "$work_dir/fixture/read-only-probe.txt" 2>/dev/null; then
      report PASS 'fixture inofensiva' 'arquivo de texto temporário criado com permissões privadas'
    else
      report FAIL 'fixture inofensiva' 'não foi possível criar fixture temporária privada'
    fi
  else
    report FAIL 'fixture inofensiva' 'não foi possível criar diretório temporário privado'
  fi

  host_userns=$(readlink /proc/self/ns/user 2>/dev/null || true)
  host_netns=$(readlink /proc/self/ns/net 2>/dev/null || true)
  host_mntns=$(readlink /proc/self/ns/mnt 2>/dev/null || true)
  apparmor_denial_count=0
  if [[ -n "$work_dir" && -n "$bwrap_path" ]]; then
    common_args=(--ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev)
    ns_common=(--die-with-parent --new-session "${common_args[@]}")

    capture timeout 8s "$bwrap_path" --unshare-user "${ns_common[@]}" -- /usr/bin/readlink /proc/self/ns/user
    if (( result_code == 0 )) && [[ -n "$host_userns" && "$result_output" != "$host_userns" ]]; then
      report PASS 'user namespace isolado' 'namespace criado e ID diferente do processo host'
    elif (( result_code != 0 )); then report_command_failure 'user namespace isolado' 'o comando de namespace não concluiu'; else report_assertion_failure 'user namespace isolado' 'o comando iniciou, mas o ID de namespace não mudou ou não pôde ser lido'; fi

    capture timeout 8s "$bwrap_path" --unshare-user --unshare-net "${ns_common[@]}" -- /usr/bin/readlink /proc/self/ns/net
    network_namespace_id=$result_output
    if (( result_code == 0 )) && [[ -n "$host_netns" && "$network_namespace_id" != "$host_netns" ]]; then
      report PASS 'network namespace isolado' 'namespace criado e ID diferente do processo host'
    elif (( result_code != 0 )); then report_command_failure 'network namespace isolado' 'o comando de namespace não concluiu'; else report_assertion_failure 'network namespace isolado' 'o comando iniciou, mas o ID de namespace não mudou ou não pôde ser lido'; fi

    capture timeout 8s "$bwrap_path" --unshare-user "${ns_common[@]}" -- /usr/bin/readlink /proc/self/ns/mnt
    if (( result_code == 0 )) && [[ -n "$host_mntns" && "$result_output" != "$host_mntns" ]]; then
      report PASS 'mount namespace isolado' 'namespace criado e ID diferente do processo host'
    elif (( result_code != 0 )); then report_command_failure 'mount namespace isolado' 'o comando de namespace não concluiu'; else report_assertion_failure 'mount namespace isolado' 'o comando iniciou, mas o ID de namespace não mudou ou não pôde ser lido'; fi

    minimal_args=(--unshare-all "${ns_common[@]}" --setenv LC_ALL C -- /usr/bin/true)
    capture timeout 8s "$bwrap_path" "${minimal_args[@]}"
    if (( result_code == 0 )); then report PASS 'execução mínima Bubblewrap' 'bwrap --unshare-all montou /usr e dependências e executou /usr/bin/true'; else report_command_failure 'execução mínima Bubblewrap' 'o comando mínimo com mount de /usr falhou'; fi

    if [[ "$bwrap_path" == /usr/bin/bwrap && "$prlimit_path" == /usr/bin/prlimit && -d "$work_dir/fixture" ]]; then
      executor_args=(--unshare-all --die-with-parent --new-session --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --ro-bind "$work_dir/fixture" /input --proc /proc --dev /dev --tmpfs /tmp --chdir /tmp --setenv HOME /tmp --setenv PATH /usr/bin --setenv LC_ALL C --setenv OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY /db --setenv SEMGREP_SEND_METRICS off -- /usr/bin/true)
      capture timeout 8s /usr/bin/prlimit --as=2147483648 --cpu=120 --nproc="$executor_nproc" -- /usr/bin/bwrap "${executor_args[@]}"
      if (( result_code == 0 )); then report PASS 'opções do executor HOM-003' 'Bubblewrap iniciou com as mesmas opções e montagens essenciais do executor'; else report_command_failure 'opções do executor HOM-003' 'a inicialização com configuração completa falhou'; fi

      readonly_args=(--unshare-all --die-with-parent --new-session --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --ro-bind "$work_dir/fixture" /input --proc /proc --dev /dev --tmpfs /tmp --chdir /tmp --setenv HOME /tmp --setenv PATH /usr/bin --setenv LC_ALL C -- /usr/bin/dash -c 'printf "%s\n" SELFTEST_RO_PROBE_STARTED; if printf probe > /input/write-probe 2>/dev/null; then exit 0; else exit 73; fi')
      capture timeout 8s /usr/bin/prlimit --as=2147483648 --cpu=120 --nproc="$executor_nproc" -- /usr/bin/bwrap "${readonly_args[@]}"
      if covil_self_test_readonly_probe_passed "$result_code" "$result_output" "$work_dir/fixture/write-probe"; then
        report PASS 'montagem somente para leitura' 'o processo interno iniciou, emitiu marcador, e a escrita na montagem read-only falhou'
      elif (( result_code != 0 )) && [[ "$result_output" != *'SELFTEST_RO_PROBE_STARTED'* ]]; then
        report_command_failure 'montagem somente para leitura' 'o processo interno não comprovou inicialização; falha de bootstrap não conta como prova de read-only'
      else
        report_assertion_failure 'montagem somente para leitura' 'o processo iniciou, mas não comprovou a recusa da escrita na fixture'
      fi

      capture timeout 8s /usr/bin/prlimit --as=2147483648 --cpu=120 --nproc="$executor_nproc" -- /usr/bin/bwrap --unshare-all --die-with-parent --new-session --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --ro-bind "$work_dir/fixture" /input --proc /proc --dev /dev --tmpfs /tmp --chdir /tmp --setenv HOME /tmp --setenv PATH /usr/bin -- /usr/bin/cat /proc/self/limits
      if (( result_code == 0 )) && grep -Eq '^Max address space[[:space:]]+2147483648[[:space:]]+2147483648' <<<"$result_output" && grep -Eq '^Max cpu time[[:space:]]+120[[:space:]]+120' <<<"$result_output" && grep -Eq "^Max processes[[:space:]]+${executor_nproc}[[:space:]]+${executor_nproc}" <<<"$result_output"; then
        report PASS 'limites de processos e recursos' "RLIMIT_AS=2 GiB, RLIMIT_CPU=120 s e RLIMIT_NPROC=$executor_nproc observados no processo confinado"
      elif (( result_code != 0 )); then report_command_failure 'limites de processos e recursos' 'o processo confinado não informou os limites esperados'; else report_assertion_failure 'limites de processos e recursos' 'os limites observados não correspondem à configuração do executor'; fi

      capture timeout 8s /usr/bin/prlimit --as=2147483648 --cpu=120 --nproc="$executor_nproc" -- /usr/bin/bwrap --unshare-all --die-with-parent --new-session --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --ro-bind "$work_dir/fixture" /input --proc /proc --dev /dev --tmpfs /tmp --chdir /tmp --setenv HOME /tmp --setenv PATH /usr/bin -- /usr/bin/readlink /proc/self/ns/net
      full_network_namespace_id=$result_output
      full_network_probe_code=$result_code
      full_network_probe_error=$result_error
      capture timeout 8s /usr/bin/prlimit --as=2147483648 --cpu=120 --nproc="$executor_nproc" -- /usr/bin/bwrap --unshare-all --die-with-parent --new-session --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --ro-bind "$work_dir/fixture" /input --proc /proc --dev /dev --tmpfs /tmp --chdir /tmp --setenv HOME /tmp --setenv PATH /usr/bin -- /usr/bin/cat /proc/net/dev
      if (( full_network_probe_code != 0 )); then
        result_code=$full_network_probe_code
        result_error=$full_network_probe_error
        report_command_failure 'isolamento de rede efetivo' 'a leitura do network namespace interno falhou'
      elif (( result_code != 0 )); then
        report_command_failure 'isolamento de rede efetivo' 'a leitura das interfaces internas falhou'
      elif [[ -n "$host_netns" && "$full_network_namespace_id" != "$host_netns" && -n "$network_namespace_id" ]] && ! covil_self_test_has_external_interface "$result_output"; then
        report PASS 'isolamento de rede efetivo' 'network namespace distinto e sem interfaces externas; nenhuma conexão de rede foi tentada'
      else report_assertion_failure 'isolamento de rede efetivo' 'namespace distinto ou ausência de interfaces externas não foi comprovada'; fi
    else
      report SKIP 'opções do executor HOM-003' 'requer /usr/bin/bwrap, /usr/bin/prlimit e fixture temporária'
      report SKIP 'montagem somente para leitura' 'requer montagem Bubblewrap completa'
      report SKIP 'limites de processos e recursos' 'requer os caminhos fixos do executor'
      report SKIP 'isolamento de rede efetivo' 'requer execução completa com namespace de rede'
    fi
  else
    report SKIP 'user namespace isolado' 'Bubblewrap ou fixture temporária indisponível'
    report SKIP 'network namespace isolado' 'Bubblewrap ou fixture temporária indisponível'
    report SKIP 'mount namespace isolado' 'Bubblewrap ou fixture temporária indisponível'
    report SKIP 'execução mínima Bubblewrap' 'Bubblewrap ou fixture temporária indisponível'
    report SKIP 'opções do executor HOM-003' 'Bubblewrap ou fixture temporária indisponível'
    report SKIP 'montagem somente para leitura' 'Bubblewrap ou fixture temporária indisponível'
    report SKIP 'limites de processos e recursos' 'Bubblewrap ou fixture temporária indisponível'
    report SKIP 'isolamento de rede efetivo' 'Bubblewrap ou fixture temporária indisponível'
  fi
fi

apparmor_denial_count=0
if apparmor_denials_accessible; then
  apparmor_denial_count=$(timeout 5s journalctl -k --since=-15min --no-pager -o cat 2>/dev/null | grep -Eic 'apparmor=.*DENIED.*(bwrap|unpriv_bwrap|cap_sys_admin)|apparmor.*DENIED.*(bwrap|unpriv_bwrap|cap_sys_admin)' || true)
  report PASS 'eventos AppArmor recentes' "$apparmor_denial_count negação(ões) relevante(s) nos últimos 15 minutos; conteúdo bruto omitido"
else
  report SKIP 'eventos AppArmor recentes' 'journal do kernel indisponível para este usuário; nenhuma leitura privilegiada foi tentada'
fi

if (( resource_exhaustion_detected == 1 )); then
  report PASS 'causa provável do bloqueio' "esgotamento de recursos identificado; ${uid_task_count:-desconhecido} tarefas/threads observadas no UID e RLIMIT_NPROC=$executor_nproc"
elif (( apparmor_denial_count > 0 && permission_failure_detected == 1 )); then
  report PASS 'causa provável do bloqueio' 'restrição do AppArmor confirmada por evento relevante do kernel'
elif (( permission_failure_detected == 1 )) && [[ ${apparmor_userns_value:-} == 1 && "$apparmor_profile" == *bwrap* ]]; then
  report PASS 'causa provável do bloqueio' 'AppArmor é a causa provável pelo sysctl ativo e perfil Bubblewrap confinado; não houve evento de auditoria acessível para confirmação'
elif [[ ${userns_clone_value:-} == 0 || ${max_userns_value:-} == 0 ]]; then
  report PASS 'causa provável do bloqueio' 'restrição de namespaces configurada no kernel'
elif (( external_sandbox_detected == 1 )) && (( failures > 0 )); then
  report SKIP 'causa provável do bloqueio' 'sandbox externo identificado; sem evento de auditoria não é possível atribuir a política efetiva'
elif (( failures > 0 )); then
  report SKIP 'causa provável do bloqueio' 'diagnóstico inconclusivo: falha observada sem evidência suficiente para distinguir usuário, kernel, AppArmor ou sandbox externo'
else
  report PASS 'causa provável do bloqueio' 'nenhum bloqueio de namespace foi observado nos ensaios realizados'
fi

if [[ -n "$work_dir" ]]; then cleanup_workdir; trap - EXIT HUP INT TERM; else report SKIP 'limpeza de recursos temporários' 'nenhum diretório temporário foi criado'; fi
printf 'Resumo: %d FAIL, %d SKIP\n' "$failures" "$skips"
if (( failures > 0 )); then exit 1; fi
if (( skips > 0 )); then exit 2; fi
exit 0
