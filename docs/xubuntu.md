# Dependências locais no Xubuntu

Os scripts operam sem mudar o sistema por padrão:

```sh
bash scripts/check-dependencies.sh
bash scripts/install-dependencies.sh osv-scanner
bash scripts/install-dependencies.sh --apply retirejs
```

O diagnóstico é somente leitura. Ele mostra distribuição/arquitetura, disponibilidade e versão de Node/npm, ClamAV, YARA, OSV-Scanner, Gitleaks, Retire.js, Semgrep CE, bubblewrap e prlimit; verifica caminhos configurados para bases/regras e faz um ensaio mínimo de criação de namespace Bubblewrap (sem montar pacote ou executar scanner). Retorna `0` quando não encontra ausência/incompatibilidade nas verificações realizadas, `2` quando o diagnóstico está incompleto ou encontra dependência/configuração incompatível e `1` para uso inválido. Mesmo `0` não significa teste operacional: o script não executa fixture, não prova isolamento completo, licença, integridade ou atualidade das bases, e nunca instala/atualiza nada.

Variáveis locais opcionais: `COVIL_YARA_RULES`, `COVIL_OSV_DB` (raiz do cache offline OSV), `COVIL_RETIRE_DB` (arquivo `jsrepository.json`) e `COVIL_SEMGREP_RULES` (arquivo YAML local). O script não imprime os caminhos completos nem lê conteúdo sensível das regras; registra apenas a condição legível/inacessível. Gitleaks usa regras embutidas no executável.

`install-dependencies.sh` detecta Ubuntu/Xubuntu e apresenta plano sem alteração por padrão. `--apply` é obrigatório. APT só prossegue se o candidato corresponder à versão fixada no adaptador, usa os repositórios e validação de assinaturas já configurados, e pode exigir privilégios administrativos. Não atualiza índices, bases, certificados, regras, PATH nem serviços silenciosamente. OSV-Scanner e Gitleaks só são instaláveis pelo script quando os repositórios APT locais oferecem exatamente as versões suportadas; caso contrário, ele recusa sem baixar binários. Retire.js é dependência npm do projeto em versão exata; `--apply retirejs` executa `npm ci --ignore-scripts` no checkout. Semgrep CE não tem instalador automático implementado: exige artefato oficial verificado e ambiente Python isolado preparado pelo administrador. Para o núcleo TypeScript, use a versão de Node compatível com `package.json` e `npm ci` conforme o procedimento controlado do checkout.

### Preparação manual auditável (sem instalação automática pelo Inspect)

No Xubuntu de homologação, registre primeiro `cat /etc/os-release`, `uname -m`, `node --version`, `npm --version`, `bwrap --version` e execute `bash scripts/check-dependencies.sh`. Instale os pacotes de sistema somente após revisão do operador e confirmação de que o candidato corresponde às versões acima. Neste host de desenvolvimento (Ubuntu 24.04 x86_64), APT não oferece OSV-Scanner nem a versão fixada do Gitleaks; o candidato Gitleaks observado é 8.16.0, portanto incompatível. Não use esse candidato.

Para OSV-Scanner 2.7.1 e Gitleaks 8.30.1, obtenha o ativo Linux amd64 da página oficial de releases do projeto, baixe também o arquivo oficial de checksums/proveniência da mesma release, valide o hash/assinatura conforme instrução upstream e só então instale o binário versionado no caminho esperado pelo executor (`/usr/bin/osv-scanner` ou `/usr/bin/gitleaks`) mediante procedimento administrativo. Não use `latest`, `curl | sh`, checksum copiado de terceiros ou arquivo sem proveniência. Verifique depois `--version` e o hash do binário no registro da homologação.

Instale Semgrep CE 1.187.0 em ambiente Python isolado, sem login, regras remotas ou telemetria; o executável fixo precisa estar acessível em `/usr/bin/semgrep` e todas as dependências precisam residir sob `/usr`, único prefixo de sistema montado no sandbox. A instalação deve ser feita pelo administrador com um lock de dependências e hashes de wheels registrados. O Inspect não cria esse ambiente. Para OSV, prepare previamente o cache offline com o mecanismo oficial do OSV-Scanner em máquina/rede autorizada, registre data, origem, licença e hash da base, transfira-o ao host de forma controlada e configure `COVIL_OSV_DB`. Para Retire.js, configure um `jsrepository.json` local obtido de fonte licenciada e registre hash/data. Não atualize base durante a inspeção.

Configure regras locais YARA e Semgrep somente após revisão de licença e hash; configure `COVIL_YARA_RULES`, `COVIL_SEMGREP_RULES`, `COVIL_OSV_DB` e `COVIL_RETIRE_DB` na sessão de homologação, sem gravar caminhos/segredos em logs públicos. Para cada versão compatível, mantenha uma fixture inofensiva por scanner, registre o SHA-256 da fixture e execute a suíte `npm test`; ela exercita parsers simulados. A validação operacional real exige ainda executar `analyzeReadyObject` sobre um VLG de teste admitido pela HOM-002 e comprovar os oito estados e referências de evidência; a checagem de dependências sozinha não faz isso.

O repositório contém a integração opt-in `test/operational-round.test.ts`. Depois de configurar as seis dependências externas, execute `COVIL_RUN_REAL_SCANS=1 COVIL_YARA_RULES=/caminho/regras.yar COVIL_YARA_RULES_LICENSE=SPDX COVIL_OSV_DB=/caminho/osv-cache COVIL_RETIRE_DB=/caminho/jsrepository.json COVIL_SEMGREP_RULES=/caminho/regras.yml COVIL_SEMGREP_RULES_LICENSE=SPDX npm test`. A variável opt-in é obrigatória para iniciar scanners reais; sem ela, o teste fica explicitamente skipped. O fixture VLG é local, assinado com chave de teste e mantido na quarentena. O teste falha se qualquer adaptador externo falhar, se a evidência estiver corrompida ou se o objeto original mudar. A saída registra versão, estado, contagem de achados, hashes das evidências e orçamento, nunca saída nativa ou trechos de conteúdo.

### Namespaces e AppArmor

Bubblewrap deve conseguir criar namespaces de usuário e rede. Em Xubuntu, inspecione `sysctl kernel.apparmor_restrict_unprivileged_userns`, `/proc/self/attr/current`, o estado do serviço AppArmor e eventos de auditoria do kernel. Ubuntu 24.04 pode restringir namespaces não privilegiados por AppArmor mesmo quando `kernel.unprivileged_userns_clone=1`. Se o ensaio do script falhar, não desative AppArmor nem relaxe globalmente sysctls: peça ao administrador para revisar a política local do Bubblewrap, testar uma exceção mínima e controlada para o perfil de usuário não privilegiado e repetir o diagnóstico e os testes de isolamento. Sem namespace funcional, os adaptadores externos devem permanecer `failed` e a HOM-003 não está operacionalmente homologada.

### Autodiagnóstico do ambiente Linux

No terminal normal do Xubuntu, na raiz do checkout, execute:

```sh
bash scripts/self-test-environment.sh
```

O script não depende de Node, dos scanners nem das bases/regras. Deve ser executado como usuário comum. Não chama `sudo`, não instala pacotes, não altera sysctls ou perfis, não abre conexões, não executa arquivos VLG e limpa a fixture/diretório temporário ao terminar. Testa namespaces e opções locais do Bubblewrap, incluindo os mounts e limites essenciais do executor HOM-003. Resultados individuais usam `PASS`, `FAIL` ou `SKIP`; justificativas e causa provável são impressas sem exibir conteúdo bruto de auditoria. Código de saída `0`: nenhum teste falhou nem foi skipped; `1`: pelo menos um FAIL; `2`: sem FAIL, mas diagnóstico incompleto por SKIP. Um resultado `FAIL` em ensaios dependentes de namespace bloqueado não prova defeito do mount read-only ou dos limites; indica que o sandbox não chegou à execução do comando interno. O relatório não tenta resolver a política do host.

Registro comparativo executado no ambiente atual do Codex em 2026-11-27 (não é o terminal normal do operador): Ubuntu 24.04, kernel `6.8.0-149-generic`, x86_64; UID/GID 1000, grupos numéricos 1000 e 65534; sem TTY interativo nesta execução; Bubblewrap 0.9.0 em `/usr/bin/bwrap`, prlimit 2.39.3 em `/usr/bin/prlimit`. Limites herdados do usuário não indicaram restrição: NPROC máximo 36.436, CPU e memória virtual ilimitadas. Parâmetros observados: `unprivileged_userns_clone=1`, `max_user_namespaces=2147483647`, `apparmor_restrict_unprivileged_userns=1` e `apparmor_restrict_unprivileged_unconfined=0`. Perfil aplicado: `bwrap//&unpriv_bwrap (enforce)`. O script não encontrou marcador adicional de container/Codex em cgroup e deixou essa identificação como `SKIP`; o contexto de execução Codex é conhecido externamente, mas não foi inferido pelo script.

Nesse registro, a criação dos user/network/mount namespaces, execução mínima, execução com opções HOM-003, mount somente para leitura, aplicação dos limites e verificação de isolamento de rede retornaram `FAIL` porque Bubblewrap não conseguiu criar o namespace pai. A causa mais provável é AppArmor: flag de restrição ativa e processo sob o perfil filho confinado do Bubblewrap. A consulta ao journal do kernel estava acessível, mas não encontrou negações relevantes nos 15 minutos anteriores; portanto, a causa é provável, não confirmada por evento recente. Os testes internos de mount, rede e `prlimit` não foram alcançados. A limpeza temporária passou. Resumo: 8 FAIL, 1 SKIP; o script saiu com código 1. Execute o mesmo comando no terminal normal do operador e compartilhe a saída completa para comparar os ambientes.

O perfil AppArmor é uma evidência de confinamento, mas não basta sozinho para afirmar que o kernel ou o sandbox externo são a causa de qualquer falha. Quando não houver evento ou configuração suficiente, o script declara diagnóstico inconclusivo em vez de atribuir a causa por suposição.

| Componente | Versão fixada | Licença do executável/biblioteca | Dados, atualização e observação |
|---|---:|---|---|
| ClamAV | 1.5.4 no adaptador atual | GPL-2.0 e componentes com outros termos | Requer `/var/lib/clamav` e certificados em `/etc/clamav/certs`. Atualização da base é operação administrativa separada; base não verificada aqui quanto à licença/frescor. |
| YARA | 4.5.0 no adaptador atual | BSD-3-Clause para o código do pacote Ubuntu observado | O operador fornece regra local; licenças/regras posteriores não estão incluídas na licença do programa. |
| OSV-Scanner | 2.7.1 | Apache-2.0 | Modo `--offline` usa cache baixado previamente e não solicita atualização durante a inspeção. Atualização é operação separada, auditável e externa ao Inspect. |
| Gitleaks | 8.30.1 | MIT | Regras compiladas no binário; saída de segredos é descartada/sanitizada. Sem base remota. |
| Retire.js | 6.1.2 | Apache-2.0 | Dependência travada em `package-lock.json`; exige `jsrepository.json` local. A licença/frescor do repositório é separada e deve ser verificada. |
| Semgrep CE | 1.187.0 | LGPL-2.1 | Regras em YAML local, com telemetria desligada. Licença do arquivo de regras deve ser verificada independentemente. |
| Isolamento | bubblewrap + prlimit | Ferramentas do sistema | Requer Linux com namespaces permitidos pelo kernel/política local; `/usr/bin/bwrap` e `/usr/bin/prlimit`. `self-test-environment.sh` verifica os namespaces, mounts, rede e limites do perfil do executor sem instalar/configurar o host. |

Versões são estáticas para reprodução. Atualizações de ferramentas, engines, bases ou regras requerem alteração versionada e testes de compatibilidade; não usar referência `latest`. As fontes de instalação e atualizações devem ser oficiais, com assinatura/checksum verificável quando disponível. O plano APT não altera configuração de repositório.

Para remover dependências instaladas via APT, revise e execute os comandos APT apropriados como administrador; o script não remove pacotes, dados, configurações ou bases. Para remover a dependência npm, edite `package.json`/lockfile por mudança de código e reinstale o checkout. Instalações Semgrep gerenciadas externamente devem ser removidas pelo mesmo gerenciador isolado usado pelo operador. Nenhum desses passos de remoção é executado automaticamente.

Não foi feita instalação de ferramenta externa no host durante esta revisão. O pacote npm Retire.js entrou como dependência de runtime fixada no lockfile do projeto; isso não instalou nem alterou software do sistema.
