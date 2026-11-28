# Dependências locais no Xubuntu

Os scripts operam sem mudar o sistema por padrão:

```sh
bash scripts/check-dependencies.sh
bash scripts/install-dependencies.sh osv-scanner
bash scripts/install-dependencies.sh --apply retirejs
```

O diagnóstico é somente leitura. Ele mostra distribuição/arquitetura, disponibilidade e versão de Node/npm, ClamAV, YARA, OSV-Scanner, Gitleaks, Retire.js, Semgrep CE, bubblewrap e prlimit; verifica caminhos configurados para bases/regras e faz um ensaio mínimo de criação de namespace Bubblewrap (sem montar pacote ou executar scanner). Retorna `0` quando não encontra ausência/incompatibilidade nas verificações realizadas, `2` quando o diagnóstico está incompleto ou encontra dependência/configuração incompatível e `1` para uso inválido. Mesmo `0` não significa teste operacional: o script não executa fixture, não prova isolamento completo, licença, integridade ou atualidade das bases, e nunca instala/atualiza nada.

Variáveis locais opcionais: `COVIL_YARA_RULES`, `COVIL_OSV_DB` (raiz do cache offline OSV), `COVIL_RETIRE_DB` (arquivo `jsrepository.json`) e `COVIL_SEMGREP_RULES` (arquivo YAML local). O script não imprime os caminhos completos nem lê conteúdo sensível das regras; registra apenas a condição legível/inacessível. Gitleaks usa regras embutidas no executável.

`install-dependencies.sh` detecta Ubuntu/Xubuntu e apresenta plano sem alteração por padrão. `--apply` é obrigatório. APT tem prioridade quando o candidato corresponde à versão fixada; usa os repositórios e validação de assinaturas já configurados. OSV-Scanner 2.7.1 e Gitleaks 8.30.1 usam a release oficial do GitHub quando o candidato APT é ausente/incompatível. O instalador recusa substituir executável gerenciado pelo APT. Retire.js é dependência npm do projeto em versão exata; `--apply retirejs` executa `npm ci --ignore-scripts` no checkout. Semgrep CE 1.187.0 usa lock Python por hashes PyPI, baixa wheels como usuário comum e instala offline em venv root-owned; veja o procedimento abaixo. Nenhuma instalação é feita sem `--apply`.

#### Semgrep CE 1.187.0

O lock compatível com Xubuntu 24.04 x86_64 e Python 3.12 está em `requirements/semgrep-py312-linux-x86_64.lock`; o registro JSON associado contém os nomes dos wheels, hashes SHA-256, URLs PyPI e licenças declaradas. A criação do lock consultou `https://pypi.org/pypi/<nome>/<versão>/json`; `semgrep-wheelhouse.py` repete a validação oficial antes do download. As 67 dependências transitivas estão fixadas. Não é um lock multiplataforma.

Por padrão, o instalador apenas mostra o plano:

```sh
bash scripts/install-dependencies.sh semgrep
```

Com autorização explícita, executar como usuário comum. Ele baixa os wheels para diretório temporário privado, compara cada arquivo com os hashes do lock e valida o SHA publicado no PyPI. Depois, solicita privilégio administrativo somente para criar `/usr/lib/covil-inspect/semgrep-1.187.0`, instalar com `--no-index --no-deps --require-hashes` e publicar wrapper root-owned `/usr/bin/semgrep`. O diretório e o wrapper não podem ser graváveis por usuários comuns. A pasta temporária dos wheels é removida ao terminar. Para reutilizar wheelhouse pré-baixado pelo operador, use `COVIL_SEMGREP_WHEELHOUSE=/caminho/wheels bash scripts/install-dependencies.sh --apply semgrep`; o instalador valida novamente os hashes locais e os metadados PyPI antes da instalação.

O procedimento não instala bibliotecas no Python global, não usa `--break-system-packages` e não baixa durante a etapa privilegiada. Um `semgrep` já funcional na versão fixada é preservado; caminhos root-owned incompatíveis e executáveis gerenciados pelo APT são tratados como conflito e não substituídos. Repetir a instalação compatível é no-op. Para verificar/baixar antes de instalar, como usuário comum: `python3 scripts/semgrep-wheelhouse.py download --wheelhouse /caminho/wheels`; para validar localmente: `python3 scripts/semgrep-wheelhouse.py verify --wheelhouse /caminho/wheels --pypi`.

### Instalação assistida e preparação auditável de dados

No Xubuntu de homologação, registre primeiro `cat /etc/os-release`, `uname -m`, `node --version`, `npm --version`, `bwrap --version` e execute `bash scripts/check-dependencies.sh`. Instale os pacotes de sistema somente após revisão do operador e confirmação de que o candidato corresponde às versões acima. Neste host de desenvolvimento (Ubuntu 24.04 x86_64), APT não oferece OSV-Scanner nem a versão fixada do Gitleaks; o candidato Gitleaks observado é 8.16.0, portanto incompatível. Não use esse candidato.

Para OSV-Scanner 2.7.1 e Gitleaks 8.30.1, use o fluxo assistido integrado. Sem `--apply`, o comando apenas apresenta o plano; com autorização, o script prioriza APT somente quando o candidato corresponde à versão fixada. Caso contrário, baixa o ativo e o arquivo oficial de checksums da release do GitHub como usuário comum, valida SHA-256 e só então solicita privilégio para instalar em `/usr/bin`. Binário já compatível é preservado; executável gerenciado pelo APT não é substituído. Não use `latest`, `curl | sh` ou checksum de terceiros.

Apresente e revise os planos:

```sh
bash scripts/install-dependencies.sh osv-scanner
bash scripts/install-dependencies.sh gitleaks
# Após revisar o plano e autorizar cada alteração:
bash scripts/install-dependencies.sh --apply osv-scanner
bash scripts/install-dependencies.sh --apply gitleaks
```

Para remover ferramentas APT, use o gerenciador de pacotes. Para binários instalados pelo fallback, confirme primeiro `dpkg -S /usr/bin/osv-scanner /usr/bin/gitleaks`; remova manualmente apenas os que não forem gerenciados e não forem compartilhados. O instalador não remove ferramentas.

Semgrep CE 1.187.0 é instalado pelo fluxo acima em ambiente Python isolado, sem login, regras remotas ou telemetria; `/usr/bin/semgrep` e o runtime sob `/usr` ficam acessíveis ao sandbox. A licença LGPL-2.1 do mecanismo não licencia automaticamente as regras; não use regras remotas ou upstream sem análise jurídica. O Inspect exige YAML local e licença declarada. Para Retire.js, use `repository/jsrepository-v5.json` no commit oficial `da66c52a5a5a60f949d19adc04c0bd8ea38a24b9` (snapshot consultado em 2026-11-27), valide commit e hash do arquivo, registre data/origem/licença aplicável aos dados e configure `COVIL_RETIRE_DB`. Não atualize bases durante a inspeção.

ClamAV usa `freshclam` oficial para preparar `/var/lib/clamav`; executar atualização requer autorização explícita e pode exigir conta administrativa. Verifique certificados de sistema legíveis em `/etc/clamav/certs`, versões, datas e hashes das bases `.cvd`/`.cld`. Não desabilite validação TLS nem inicie/alterne serviços automaticamente. YARA usa inicialmente ReversingLabs YARA Rules sob MIT. Snapshot registrado: commit `e0a0be54aa1e11ccfd6854e4f19e9476f328fd84`; verifique o SHA após obter o repositório por HTTPS e registre o hash SHA-256 do arquivo de regras efetivamente configurado. O commit upstream não está assinado/verificado pelo GitHub, então a origem HTTPS, o SHA fixado, a licença e o hash do arquivo devem constar no registro de homologação. Valide compatibilidade com YARA 4.5.0 antes de apontar `COVIL_YARA_RULES`. O executor aceita arquivo único, então selecione/consolide módulos e includes e verifique-os antes da rodada.

Para OSV-Scanner, o download inicial é uma ação separada da inspeção e só deve ser executado após autorização explícita do operador: `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/caminho/osv-cache osv-scanner --offline-vulnerabilities --download-offline-databases <diretório-vazio-de-fixture>`. O modo de inspeção continua offline e aponta para a base preexistente; registre horário UTC, versão, origem oficial, licença aplicável e hashes. Consulte a documentação oficial para limitações de ecossistema/cobertura. Para Retire.js, o arquivo de base da tag v6.1.2 é dado de vulnerabilidade separado da licença do executável; valide e registre hash/data antes de uso.

Todas as instalações e downloads acima são planos, não ações executadas automaticamente por `check-dependencies.sh`. O instalador apresenta plano por padrão; use `--apply` somente depois de revisar cada ação. A atualização de bases/regra não ocorre ao rodar scanners. Configure `COVIL_YARA_RULES`, `COVIL_SEMGREP_RULES`, `COVIL_OSV_DB` e `COVIL_RETIRE_DB` com caminhos absolutos e licenças aprovadas. O diagnóstico não baixa nem altera o sistema.

Para executar a rodada consolidada real no terminal do operador, da raiz do checkout, configure caminhos locais verificados e execute:

```sh
COVIL_RUN_REAL_SCANS=1 \
COVIL_YARA_RULES=/caminho/regras.yar \
COVIL_YARA_RULES_LICENSE=MIT \
COVIL_OSV_DB=/caminho/osv-cache \
COVIL_RETIRE_DB=/caminho/jsrepository-v5.json \
COVIL_SEMGREP_RULES="$PWD/rules/semgrep-hom003.yml" \
COVIL_SEMGREP_RULES_LICENSE=MIT \
npm test
```

`test/operational-round.test.ts` usa fixture VLG benigna mantida no teste, não executa seu conteúdo e aciona o executor de produção. Requer os seis scanners, regras/bases e Bubblewrap funcionais. A CA no teste permanece simulada. O teste real falha se houver ferramenta ausente, saída inválida ou evidência inconsistente; sem `COVIL_RUN_REAL_SCANS=1` ele fica skipped. A saída registra versão, estado, contagem de achados, hashes das evidências e orçamento, nunca saída nativa ou trechos de conteúdo.

### Namespaces e AppArmor

Bubblewrap deve conseguir criar namespaces de usuário e rede. Em Xubuntu, inspecione `sysctl kernel.apparmor_restrict_unprivileged_userns`, `/proc/self/attr/current`, o estado do serviço AppArmor e eventos de auditoria do kernel. Ubuntu 24.04 pode restringir namespaces não privilegiados por AppArmor mesmo quando `kernel.unprivileged_userns_clone=1`. Antes de atribuir uma falha ao AppArmor, examine a justificativa do autodiagnóstico: `Resource temporarily unavailable`/`EAGAIN` indica provável esgotamento de tarefas por `RLIMIT_NPROC`; mensagens de permissão exigem correlação com perfil e auditoria. Não desative AppArmor nem relaxe sysctls globais. Se houver evidência de negação AppArmor, peça ao administrador revisão de política mínima e controlada; caso contrário investigue a causa indicada ou mantenha diagnóstico inconclusivo. Sem namespace funcional, os adaptadores externos devem permanecer `failed` e a HOM-003 não está operacionalmente homologada.

### Autodiagnóstico do ambiente Linux

No terminal normal do Xubuntu, na raiz do checkout, execute:

```sh
bash scripts/self-test-environment.sh
```

O limite de processos do executor é centralizado para os scans e version probes. `COVIL_EXECUTOR_NPROC` configura `RLIMIT_NPROC`; o padrão desktop de homologação é `2048`, com valores permitidos de `512` a `8192` (inteiros). Exemplo opcional para a sessão de teste: `COVIL_EXECUTOR_NPROC=2048 bash scripts/self-test-environment.sh`. O mesmo valor precisa ser exportado na sessão que executa o Inspect. O autodiagnóstico conta tarefas/threads pelo UID real e testa as opções completas do executor com esse limite. `RLIMIT_NPROC` é compartilhado por processos e threads do mesmo UID; não reserva nem limita exclusivamente os filhos de uma inspeção. Se a contagem estiver próxima do limite, a criação do namespace pode falhar com `EAGAIN` mesmo quando namespaces isolados funcionam sem esse `prlimit`.

Com `prlimit` sem sucesso, o relatório diferencia mensagens de esgotamento (`EAGAIN`, `Resource temporarily unavailable`) de erros de permissão e indisponibilidade de namespaces. AppArmor só é atribuído como causa quando há evidência correspondente; na ausência dela, o resultado permanece provável ou inconclusivo. O autodiagnóstico não muda o limite hard do usuário nem altera qualquer política do host.

Uma contenção exclusiva por inspeção poderá ser avaliada futuramente com cgroup v2 e `pids.max`, sob configuração administrativa explícita. Essa infraestrutura não está implementada nesta versão; até lá, `RLIMIT_NPROC` permanece limite por UID.

O script não depende de Node, dos scanners nem das bases/regras. Deve ser executado como usuário comum. Não chama `sudo`, não instala pacotes, não altera sysctls ou perfis, não abre conexões, não executa arquivos VLG e limpa a fixture/diretório temporário ao terminar. Testa namespaces e opções locais do Bubblewrap, incluindo os mounts e limites essenciais do executor HOM-003. O ensaio mínimo monta `/usr` e bibliotecas do sistema antes de executar `/usr/bin/true`. A prova read-only usa `LC_ALL=C`, um marcador emitido pelo processo dentro do sandbox e código de saída dedicado após a tentativa de escrita; falha de bootstrap não é considerada prova. O teste de rede valida o namespace e rejeita qualquer interface além de `lo`. Cada ensaio malsucedido mostra código de saída, causa classificada quando há evidência e erro nativo sanitizado (sem controle, caminho pessoal ou saída ilimitada). Resultados individuais usam `PASS`, `FAIL` ou `SKIP`. Código de saída `0`: nenhum teste falhou nem foi skipped; `1`: pelo menos um FAIL; `2`: sem FAIL, mas diagnóstico incompleto por SKIP. Um resultado `FAIL` em ensaios dependentes de namespace bloqueado não prova defeito do mount read-only ou dos limites; indica que o sandbox não chegou à execução do comando interno. O relatório não tenta resolver a política do host.

Registro comparativo executado no ambiente atual do Codex em 2026-11-27 (não é o terminal normal do operador): Ubuntu 24.04, kernel `6.8.0-149-generic`, x86_64; UID/GID 1000, grupos numéricos 1000 e 65534; sem TTY interativo nesta execução; Bubblewrap 0.9.0 em `/usr/bin/bwrap`, prlimit 2.39.3 em `/usr/bin/prlimit`. Limites herdados do usuário não indicaram restrição: NPROC máximo 36.436, CPU e memória virtual ilimitadas. Parâmetros observados: `unprivileged_userns_clone=1`, `max_user_namespaces=2147483647`, `apparmor_restrict_unprivileged_userns=1` e `apparmor_restrict_unprivileged_unconfined=0`. Perfil aplicado: `bwrap//&unpriv_bwrap (enforce)`. O script não encontrou marcador adicional de container/Codex em cgroup e deixou essa identificação como `SKIP`; o contexto de execução Codex é conhecido externamente, mas não foi inferido pelo script.

Nesse registro, a criação dos user/network/mount namespaces, execução mínima, execução com opções HOM-003, mount somente para leitura, aplicação dos limites e verificação de isolamento de rede retornaram `FAIL` antes que os testes internos fossem alcançados. Na execução Codex de 2026-11-27, o script ainda usava `RLIMIT_NPROC=256`; por isso, aquele resultado por si só não confirma a hipótese inicial de AppArmor e deve ser interpretado junto ao contexto confinado conhecido. A limpeza temporária passou. Resumo então registrado: 8 FAIL, 1 SKIP; código 1.

Comparação fornecida pelo operador no Xubuntu, fora do Codex: user, network e mount namespaces passaram individualmente; Bubblewrap passou com `--unshare-all --die-with-parent --new-session` e com as demais opções individuais. A configuração completa com `prlimit --nproc=256` falhou com `Resource temporarily unavailable`; `--nproc=512`, `1024` e `2048` passou. A contagem observada era 428 tarefas/threads do UID. Evidência confirma esgotamento de `RLIMIT_NPROC` por UID, e não bloqueio de namespace/AppArmor para esse ensaio. O padrão do executor foi elevado para 2048 e agora é configurável. Na execução do autodiagnóstico então reportada, user/network/mount namespaces, opções do executor e limites passaram; mínimo, prova read-only e teste de rede falharam. Esta revisão corrige defeitos desses três ensaios: mount do sistema ausente no mínimo, falso positivo/falso negativo read-only por mensagem localizada/bootstrap e lógica de interface invertida. Nenhum sysctl, perfil ou privilégio foi modificado.

Reexecução do autodiagnóstico neste ambiente Codex em 2026-11-27 com `COVIL_EXECUTOR_NPROC=2048`: contou 5 tarefas/threads visíveis para o UID e confirmou o limite hard herdado de 36.436. Namespace e Bubblewrap continuaram falhando com negação de permissões sob o perfil `bwrap//&unpriv_bwrap (enforce)`; o journal acessível não mostrou negação recente. Resultado 8 FAIL, 1 SKIP, código 1, limpeza aprovada. Cada FAIL inclui código de saída e stderr sanitizado; o read-only corretamente não passou porque o processo interno não emitiu o marcador de inicialização. Isso é evidência específica do confinamento desta execução Codex, sem contradizer os namespaces aprovados pelo operador no Xubuntu. A nova execução do operador com o script corrigido ainda precisa ser registrada.

O perfil AppArmor é uma evidência de confinamento, mas não basta sozinho para afirmar que o kernel ou o sandbox externo são a causa de qualquer falha. Quando não houver evento ou configuração suficiente, o script declara diagnóstico inconclusivo em vez de atribuir a causa por suposição.

| Componente | Versão fixada | Licença do executável/biblioteca | Dados, atualização e observação |
|---|---:|---|---|
| ClamAV | 1.5.4 no adaptador atual | GPL-2.0 e componentes com outros termos | Requer `/var/lib/clamav` e certificados em `/etc/clamav/certs`. Atualização da base é operação administrativa separada; base não verificada aqui quanto à licença/frescor. |
| YARA | 4.5.0 no adaptador atual | BSD-3-Clause para o código do pacote Ubuntu observado | Conjunto recomendado: ReversingLabs YARA Rules (MIT), snapshot oficial fixado e validado pelo operador; licença do conjunto não deriva da licença do programa. |
| OSV-Scanner | 2.7.1 | Apache-2.0 | Modo `--offline` usa cache baixado previamente e não solicita atualização durante a inspeção. Atualização é operação separada, auditável e externa ao Inspect. |
| Gitleaks | 8.30.1 | MIT | Regras compiladas no binário; saída de segredos é descartada/sanitizada. Sem base remota. |
| Retire.js | 6.1.2 | Apache-2.0 | Dependência travada em `package-lock.json`; exige `jsrepository.json` local. A licença/frescor do repositório é separada e deve ser verificada. |
| Semgrep CE | 1.187.0 | LGPL-2.1-or-later (metadados PyPI) | `rules/semgrep-hom003.yml` contém dois indicadores locais de chamadas `eval`/construtor `Function`, sob `rules/LICENSE-MIT.txt`; baixa confiança e revisão contextual obrigatória. Sem regras remotas. |
| Isolamento | bubblewrap + prlimit | Ferramentas do sistema | Requer Linux com namespaces permitidos pelo kernel/política local; `/usr/bin/bwrap` e `/usr/bin/prlimit`. `self-test-environment.sh` verifica os namespaces, mounts, rede e limites do perfil do executor sem instalar/configurar o host. |

Versões são estáticas para reprodução. Atualizações de ferramentas, engines, bases ou regras requerem alteração versionada e testes de compatibilidade; não usar referência `latest`. As fontes de instalação e atualizações devem ser oficiais, com assinatura/checksum verificável quando disponível. O plano APT não altera configuração de repositório.

Para remover dependências instaladas via APT, revise e execute os comandos APT apropriados como administrador; o script não remove pacotes, dados, configurações ou bases. Para remover a dependência npm, edite `package.json`/lockfile por mudança de código e reinstale o checkout. Instalações Semgrep gerenciadas externamente devem ser removidas pelo mesmo gerenciador isolado usado pelo operador. Nenhum desses passos de remoção é executado automaticamente.

Não foi feita instalação de ferramenta externa no host durante esta revisão. O pacote npm Retire.js entrou como dependência de runtime fixada no lockfile do projeto; isso não instalou nem alterou software do sistema.
