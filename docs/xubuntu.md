# Dependências locais no Xubuntu

Os scripts operam sem mudar o sistema por padrão:

```sh
bash scripts/check-dependencies.sh
bash scripts/install-dependencies.sh osv-scanner
bash scripts/install-dependencies.sh --apply retirejs
```

O diagnóstico é somente leitura. Ele mostra distribuição/arquitetura, disponibilidade e versão de Node/npm, ClamAV, YARA, OSV-Scanner, Gitleaks, Retire.js, Semgrep CE, bubblewrap e prlimit; verifica caminhos configurados para bases/regras e informa o que não consegue validar. Retorna `0` quando não encontra ausência/incompatibilidade nas verificações realizadas, `2` quando o diagnóstico está incompleto ou encontra dependência/configuração incompatível e `1` para uso inválido. Mesmo `0` não significa teste operacional: o script não executa fixture, não prova isolamento de namespace, licença, integridade ou atualidade das bases, e nunca instala/atualiza nada.

Variáveis locais opcionais: `COVIL_YARA_RULES`, `COVIL_OSV_DB` (raiz do cache offline OSV), `COVIL_RETIRE_DB` (arquivo `jsrepository.json`) e `COVIL_SEMGREP_RULES` (arquivo YAML local). O script não imprime os caminhos completos nem lê conteúdo sensível das regras; registra apenas a condição legível/inacessível. Gitleaks usa regras embutidas no executável.

`install-dependencies.sh` detecta Ubuntu/Xubuntu e apresenta plano sem alteração por padrão. `--apply` é obrigatório. APT só prossegue se o candidato corresponder à versão fixada no adaptador, usa os repositórios e validação de assinaturas já configurados, e pode exigir privilégios administrativos. Não atualiza índices, bases, certificados, regras, PATH nem serviços silenciosamente. OSV-Scanner e Gitleaks só são instaláveis pelo script quando os repositórios APT locais oferecem exatamente as versões suportadas; caso contrário, ele recusa sem baixar binários. Retire.js é dependência npm do projeto em versão exata; `--apply retirejs` executa `npm ci --ignore-scripts` no checkout. Semgrep CE não tem instalador automático implementado: exige artefato oficial verificado e ambiente Python isolado preparado pelo administrador. Para o núcleo TypeScript, use a versão de Node compatível com `package.json` e `npm ci` conforme o procedimento controlado do checkout.

| Componente | Versão fixada | Licença do executável/biblioteca | Dados, atualização e observação |
|---|---:|---|---|
| ClamAV | 1.5.4 no adaptador atual | GPL-2.0 e componentes com outros termos | Requer `/var/lib/clamav` e certificados em `/etc/clamav/certs`. Atualização da base é operação administrativa separada; base não verificada aqui quanto à licença/frescor. |
| YARA | 4.5.0 no adaptador atual | BSD-3-Clause para o código do pacote Ubuntu observado | O operador fornece regra local; licenças/regras posteriores não estão incluídas na licença do programa. |
| OSV-Scanner | 2.7.1 | Apache-2.0 | Modo `--offline` usa cache baixado previamente e não solicita atualização durante a inspeção. Atualização é operação separada, auditável e externa ao Inspect. |
| Gitleaks | 8.30.1 | MIT | Regras compiladas no binário; saída de segredos é descartada/sanitizada. Sem base remota. |
| Retire.js | 6.1.2 | Apache-2.0 | Dependência travada em `package-lock.json`; exige `jsrepository.json` local. A licença/frescor do repositório é separada e deve ser verificada. |
| Semgrep CE | 1.187.0 | LGPL-2.1 | Regras em YAML local, com telemetria desligada. Licença do arquivo de regras deve ser verificada independentemente. |
| Isolamento | bubblewrap + prlimit | Ferramentas do sistema | Requer Linux com namespaces permitidos pelo kernel/política local; `/usr/bin/bwrap` e `/usr/bin/prlimit`. Diagnóstico não verifica operação de namespace. |

Versões são estáticas para reprodução. Atualizações de ferramentas, engines, bases ou regras requerem alteração versionada e testes de compatibilidade; não usar referência `latest`. As fontes de instalação e atualizações devem ser oficiais, com assinatura/checksum verificável quando disponível. O plano APT não altera configuração de repositório.

Para remover dependências instaladas via APT, revise e execute os comandos APT apropriados como administrador; o script não remove pacotes, dados, configurações ou bases. Para remover a dependência npm, edite `package.json`/lockfile por mudança de código e reinstale o checkout. Instalações Semgrep gerenciadas externamente devem ser removidas pelo mesmo gerenciador isolado usado pelo operador. Nenhum desses passos de remoção é executado automaticamente.

Não foi feita instalação de ferramenta externa no host durante esta revisão. O pacote npm Retire.js entrou como dependência de runtime fixada no lockfile do projeto; isso não instalou nem alterou software do sistema.
