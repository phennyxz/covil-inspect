#!/usr/bin/env bash

# Read generated key/value configuration without eval/source. Environment values
# supplied explicitly by the operator take precedence over the saved file.
covil_load_scanner_data_config() {
  local script_dir=${1:?script directory required}
  local default_home=${HOME:-/nonexistent}/.local/share/covil-inspect
  local config_file="$default_home/scanner-data.env" key value line
  if [[ -r "$config_file" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      [[ -z "$line" || "$line" == \#* ]] && continue
      [[ "$line" == *=* ]] || { printf 'Configuração de dados inválida (linha malformada).\n' >&2; return 1; }
      key=${line%%=*}; value=${line#*=}
      case "$key" in
        COVIL_INSPECT_DATA_HOME|COVIL_CLAMAV_DB|COVIL_CLAMAV_CERTS|COVIL_YARA_RULES|COVIL_YARA_RULES_LICENSE|COVIL_OSV_DB|COVIL_RETIRE_DB|COVIL_SEMGREP_RULES|COVIL_SEMGREP_RULES_LICENSE) ;;
        *) printf 'Configuração de dados inválida (chave não autorizada).\n' >&2; return 1 ;;
      esac
      [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || { printf 'Configuração de dados inválida (caractere de controle).\n' >&2; return 1; }
      if [[ "$key" == COVIL_INSPECT_DATA_HOME ]]; then
        if [[ ! -v COVIL_INSPECT_DATA_HOME ]]; then COVIL_INSPECT_DATA_HOME=$value; fi
      elif [[ ! -v "$key" ]]; then
        export "$key=$value"
      fi
    done < "$config_file"
  fi
  COVIL_INSPECT_DATA_HOME=${COVIL_INSPECT_DATA_HOME:-$default_home}
  [[ "$COVIL_INSPECT_DATA_HOME" == /* && "$COVIL_INSPECT_DATA_HOME" != / && "$COVIL_INSPECT_DATA_HOME" != *$'\n'* && "$COVIL_INSPECT_DATA_HOME" != *$'\r'* ]] || {
    printf 'Configuração de dados inválida (raiz deve ser caminho absoluto seguro).\n' >&2
    return 1
  }
  export COVIL_INSPECT_DATA_HOME
  # Keep this argument for callers that resolve repository-local rules.
  : "$script_dir"
}
