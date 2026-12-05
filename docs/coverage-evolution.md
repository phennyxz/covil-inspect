# Evolução da cobertura auditável — COV-001 a COV-010

Decisão de gestão de 2026-12-04. Este documento define requisitos da evolução, não certifica sua implementação. Os contratos e a política vigentes continuam aplicáveis até revisão versionada e aceite explícito.

## Terminologia comum

- Rodada: passagem inicial ou complementar autorizada, identificada univocamente.
- Acionamento: chamada do adaptador; execução nativa: processo de análise efetivamente iniciado, separado de probe de versão. Inspetores internos registram execução lógica.
- Concluído, falho, ignorado: estados operacionais, não resultados de segurança.
- Escopo: arquivos do inventário validado disponibilizados ao adaptador. Elegível: arquivo pertinente ao domínio; submetido: efetivamente encaminhado; examinado: comprovadamente analisado. Não aplicável, ignorado e desconhecido são distintos.
- PASS: exame comprovado sem achado impeditivo no domínio e nas regras usadas; DENY: achado impeditivo segundo regra explícita do domínio; WARNING: ressalva; UNDETERMINED: resultado insuficiente. Nenhum desses estados equivale sozinho ao veredito HOM-005.
- Achados: ocorrências individuais, independentes do número de arquivos ou execuções. Zero é conhecido; null significa desconhecido.

## Requisitos de evolução

Registrar por rodada e acionamento identidade do inspetor, versão, configuração/regras, escopo, início/fim, estado, código de saída quando aplicável, evidências e limitações. Vincular cada arquivo ao caminho e SHA-256 do inventário HOM-002. Contadores devem derivar dos registros, sem duplicar arquivos únicos em reexecuções; preservar resultados anteriores e conflitos, inclusive DENY. Não inferir exame de ausência de achados, código de saída zero ou mera materialização. Distinguir contagem agregada de prova individual. Para OSV e Retire.js, registrar também unidades pertinentes (dependências/bibliotecas), sem confundi-las com arquivos.

A matriz é privada por padrão; exportação e contexto remoto exigem sanitização e regras de autorização existentes. Não persistir segredos Gitleaks. Respeitar limites de processos, bytes, tempo e evidências; falha de registro não autoriza aprovação. Reutilização exige revalidação de identidade, atualidade, escopo e integridade.

## Estado real da branch

Os commits 19d8eba e 9ce1053 introduzem observação privada covil.coverage-observation/0.1 anexada às evidências da rodada inicial. Contabilizam acionamentos de adaptadores, não processos nativos; não consolidam rodadas complementares. ClamAV possui interpretação inicial de saída individual; PASS/DENY nessa observação são locais ao scanner e não demonstram atualidade da base, limites efetivos ou suficiência institucional. Demais inspetores permanecem desconhecidos na observação. O contrato legado InspectorResult ainda contém contagens numéricas agregadas, inclusive zeros com basis=unknown: consumidores devem interpretá-los como desconhecidos, não como exame comprovado. A observação complementar não altera o schema ou a política HOM-005. Build, CI e testes específicos dessa evolução ainda não foram confirmados nesta revisão.

## Roteiro e critérios de aceite

| ID | Entrega | Critério |
|---|---|---|
| COV-001 | Contrato versionado | Null e zero distintos; compatibilidade explícita com histórico |
| COV-002 | Atividade | Rodadas, acionamentos, scans nativos e probes separados |
| COV-003 | Matriz individual | Inventário, evidência, aplicabilidade e contadores reconciliados |
| COV-004 | Seis adaptadores externos | Prova de cobertura por domínio, falhas e saídas incompletas |
| COV-005 | AST e Text | Registro por arquivo e limites explícitos |
| COV-006 | Autotestes | Fixtures positivas, negativas e falhas; execução real isolada |
| COV-007 | HOM-004 | Referências verificáveis, sem promoção de hipótese a prova |
| COV-008 | HOM-005/006 | Validação independente, schemas/política versionados se alterados, laudos antigos verificáveis |
| COV-009 | HOM-007 | Indicadores legíveis, exportação e CLI coerentes |
| COV-010 | Aceite real | Xubuntu, cadeia completa, casos legítimos e violações controladas |

COV-001–003 estão iniciados, não aceitos; demais etapas pendentes. Investigar Semgrep antes de repetir geração paga. A primeira aprovação positiva é objetivo de validação, não resultado garantido. A política 1.2 permanece fail-closed: cobertura individual e pertinência procedural cognitiva ainda não demonstradas impedem aprovação real.

## Invariantes para implementação e testes

A unidade de atividade é (inspectionId, roundId, inspectorId, invocationId). A unidade de cobertura de arquivo é (inspectionId, inspectorId, inventoryPath, fileSha256). Repetições não multiplicam arquivos únicos. Probes, scans e análises internas têm contadores separados. Uma tentativa que não inicia processo não conta como scan nativo. Registrar interrupções e tentativas recusadas separadamente. Contadores de atividade devem reconciliar estados terminais e pendentes.

A matriz deve incluir todo o inventário relevante, com aplicabilidade explícita e motivo para exclusões. Para cada unidade elegível, registrar submissão, exame comprovado ou desconhecido, resultado, regra e referências. Não aplicável não é PASS. Um arquivo examinado pode permanecer indeterminado. Resultados por arquivo são mutuamente exclusivos na projeção consolidada; achados individuais podem coexistir. Contagens conhecidas devem respeitar examined <= submitted <= eligible; se o domínio não permitir essa relação, registrar unidades distintas. Não usar scopeFiles como denominador de cobertura sem comprovar elegibilidade. Se a quantidade for desconhecida, usar null e expor o número de unidades sem comprovação separadamente.

Uma reexecução preserva a observação anterior. Divergência não apaga DENY; resolução exige evidência e justificativa explícitas. Mudança de objeto, regra ou configuração impede mesclar observações como se fossem equivalentes. Falha de evidência, caminho estranho ao inventário, duplicação, hash divergente, truncamento ou resultado contraditório impede considerar cobertura comprovada. O ledger é dado não confiável até validação independente.

## Matriz de compatibilidade

| Contrato vigente | Mudança planejada | Gate |
|---|---|---|
| HOM-002: recibo e inventário validado | Fonte de identidade da matriz | Revalidar bytes e inventário, sem alterar admissão |
| InspectorResult / inspector-result-0.1.json | Novo contrato de cobertura e atividade | Schema fechado, validação semântica e leitor legado explícito |
| HOM-004 1.7 | Consumir referências de cobertura | Não enviar ledger privado bruto; manter orçamento e autorização |
| HOM-005 opinion/1.1, política 1.2 | Nova projeção e eventual política revisada | Não mudar semântica/hash vigente; aprovação explícita de novas regras |
| HOM-006 perfil org.covil.inspect/0.1 | Compatibilidade de emissão e verificação | Laudos antigos continuam verificáveis sem reinterpretar veredito |
| HOM-007 | UI/CLI e armazenamento | Mesma fonte de resultados, migração testada, ausência exibida como desconhecida |

## Aceite documental e operacional

Antes de implementar cada COV, identificar arquivos de contrato, consumidores, fixtures e migrações afetados. Testes devem cobrir zero real, desconhecido, não aplicável, execução não iniciada, falha parcial, duplicação, evidência adulterada, conflito entre rodadas e limites. Para cada scanner real, testar controle benigno, controle positivo sintético e falha induzida em ambiente isolado; registrar versão, regras, base, comandos, duração e resultados esperados/observados. Testes simulados não substituem os reais.

A conclusão documental não significa conclusão de código. A revisão final exige conferir links, terminologia, schemas vigentes, política e manual contra a mesma revisão do repositório. Pendências devem ser explícitas; não declarar homologação positiva até evidência operacional suficiente. Nenhuma mudança de política, schema executável ou código é autorizada por este documento isoladamente.

## Inventário de schemas vigentes

Inventário conferido na revisão 0a5f38b5556576b236af33ca1cb08be3c16782e5. Esta conferência identifica contratos e fronteiras, não substitui testes de validação semântica.

| Arquivo em src/schemas | Fronteira COV |
|---|---|
| integrity.schema.json | Inventário SDP; preservar contrato externo |
| sdp.schema.json | Manifesto SDP; preservar contrato externo |
| signature.schema.json | Envelope de assinatura; preservar contrato externo |
| vlg.schema.json | Manifesto VLG 0.1; preservar contrato externo |
| inspector-result.schema.json | Resultado 0.1 fechado; contagens inteiras e evidências privadas; evolução versionada necessária |
| ai-analysis.schema.json | Resposta do modelo v3; não confundir com evidência determinística |
| hom004-result.schema.json | Resultado contextual 1.7; inclui deterministicResults, deterministicCoverage e institutionalSufficiency; revisar consumidores antes de migrar |
| hom005-opinion.schema.json | Parecer 1.1 fechado, política 1.2 e 17 regras; alterações incompatíveis exigem nova identidade |

A migração deve preservar os bytes e hashes dos artefatos históricos. Leitores legados não devem receber campos novos sem negociação de versão. A observação privada experimental não é um novo schema institucional ratificado. A verificação posterior dos caminhos relativos está registrada na seção seguinte.

## Auditoria de referências e recursos cognitivos

Na revisão ad03c6f7d297949e21694eefa3e0eef28e44e958, foram verificados os caminhos relativos dos links Markdown dos 23 documentos gerais (README e docs/): nenhum destino inexistente. Âncoras e URLs externas não foram verificadas.

Foram lidos os dois ADRs, AGENTS.md institucional e os dez procedimentos em src/ai/resources. Os métodos preservam a separação entre hipótese, evidência e veredito; não há necessidade de mudar seu conteúdo metodológico para iniciar COV-001. Há, porém, nove procedimentos v1.0 que ainda citam a saída covil.hom004.analysis/1.0; secret-analysis v1.1 cita 1.7. O schema de resultado vigente é 1.7 e a resposta direta do modelo usa ai-analysis v3, não o envelope final do orquestrador. A correção deve distinguir essas duas fronteiras. Como esses Markdown são recursos executáveis de instrução, versionados e vinculados por hash, não serão alterados nesta revisão exclusivamente documental: COV-007 deverá revisar versões, hashes, fixtures e compatibilidade antes de publicar a alteração.

ADR-0002 substitui o gate Gitleaks de ADR-0001 somente para VLG validado e autorizado. A referência à variável de ambiente em ADR-0002 registra o mecanismo original; HOM-007 introduziu preferência local e consentimento por inspeção, sem ampliar os perfis autorizados. A política efetiva deve ser verificada de ponta a ponta antes do aceite operacional. Nenhum ADR histórico é reescrito retroativamente.

## Matriz de rastreabilidade para execução

| ID | Entrada e comportamento esperado | Evidência e teste impeditivo |
|---|---|---|
| COV-001 | Resultado legado e novo contrato; validar versão, campos e relações | Fixtures válidas/inválidas, rejeitar campos desconhecidos e contadores incoerentes; legado preservado |
| COV-002 | Eventos do executor e adaptadores; registrar tentativas, início e término | Reconciliação com eventos de processo; probe não conta como scan; falha pré-spawn não conta execução |
| COV-003 | Inventário e observações; vincular unidades e consolidar sem duplicação | Hashes e referências verificáveis; testar adulteração, ausência, conflito e repetição |
| COV-004 | Seis ferramentas e bases fixadas; normalizar resultados específicos do domínio | Controle positivo, negativo e falha real por ferramenta; ausência de prova individual permanece desconhecida |
| COV-005 | AST/texto e arquivos elegíveis; registrar exame, erro e limitação | Fixtures de parse, arquivo incompatível e indicadores; não inferir execução dinâmica ou classificação etária |
| COV-006 | Fixtures sintéticas e ambiente isolado; executar bateria reproduzível | Relatório esperado/observado por versão, base, configuração e host; nenhuma falha ocultada |
| COV-007 | Resultados verificados e contexto autorizado; preservar proveniência e limites | Testes de referências, sanitização, orçamento e instruções versionadas; hipótese não vira prova |
| COV-008 | Resultados e política versionados; consolidar e emitir sem reinterpretar histórico | Testes de precedência, insuficiência, assinatura e verificação legada; mudança decisória exige aceite próprio |
| COV-009 | Histórico e resultados do mesmo motor; projetar UI e CLI | Testes de paridade, zero/null, falha, exportação e migração; não exibir segredos |
| COV-010 | Instalação limpa e atualizada, fixtures e pacote legítimo | Roteiro Xubuntu com evidências reais, recursos, limitações e aceite explícito; não forçar approved |

## Dependências semânticas confirmadas

HOM-004 1.7 referencia diretamente inspector-result-0.1.json em deterministicResults; sua deterministicCoverage é enum complete/partial/failed, não matriz individual. Uma evolução do resultado determinístico exige revisão desse vínculo e dos consumidores. HOM-005 1.1 resume cobertura de segurança em completeForSecurity e listas de inspetores obrigatórios/pendentes; não é substituto da matriz. O schema de resposta direta AI Analysis v3 permite procedureAssessments, mas não o exige no array required: não confundir a exigência institucional de avaliação procedural com garantia estrutural do schema. COV-007 deverá verificar o tratamento local de ausência antes de decidir alteração de contrato.

Métricas HOM-004 1.7 usam inteiros não negativos para tokens e campos inputUsageState/outputUsageState para qualificar disponibilidade. Portanto, a regra null versus zero da nova cobertura não deve ser aplicada retroativamente a essas métricas: zero com estado unavailable não significa consumo comprovadamente nulo. A apresentação deve respeitar o estado e qualquer mudança de representação exige versão compatível.

## Gate de desenho antes de codificar

COV-001 deverá definir schema concreto, enums, limites de cardinalidade e representação de evidência antes de modificar adaptadores. COV-004 deverá estabelecer a semântica de PASS/DENY por ferramenta e distinguir achado nativo de violação de política. A política 1.2 continua vigente; não existe autorização implícita para tornar approved alcançável. A revisão documental delimita esses pontos, não os decide antecipadamente.

## Desenho proposto do contrato COV-001

Proposta para ratificação, não schema vigente. Identidade sugerida: covil.coverage-ledger/0.1, independente do InspectorResult legado. Envelope fechado: schemaVersion, inspectionId, objectSha256, inventorySha256, inspectorId, inspectorVersion, configurationSha256, rulesSha256, rounds, units, observations, summary, limitations. Hashes SHA-256 hex minúsculo de 64 caracteres. Identificadores locais únicos, referências resolvidas dentro do envelope ou em evidência privada verificada. Uma mudança de versão/configuração/regras cria outra partição de análise; não mesclar contadores entre partições sem indicar a distinção.

| Registro | Campos mínimos |
|---|---|
| Rodada | roundId, kind (initial/complementary), requestedAt, state, invocations |
| Acionamento | invocationId, startedAt, endedAt, state, scopeUnitIds, operations, evidenceRefs, limitations |
| Operação | operationId, kind (probe/native_scan/internal_analysis), state, startedAt, endedAt, exitCode, evidenceRefs |
| Unidade | unitId, kind (file/dependency/library), inventoryRefs, applicability, reason |
| Observação | invocationId, unitId, submitted, examination, outcome, findingRefs, evidenceRefs, limitations |
| Resumo | activity, coverageByUnitKind, resultsByUnitKind, findings, completeness |

Estados de acionamento: pending, running, completed, partial, failed, skipped, interrupted. Operação: requested, refused, started, completed, failed, interrupted; uma falha anterior ao início deve manter startedAt null. Datas UTC canônicas; término não antecede início. exitCode null quando não aplicável/desconhecido. Aplicabilidade: eligible, not_applicable, unknown. Submissão: yes, no, unknown. Exame: verified, not_examined, unknown. Resultado: pass, deny, warning, undetermined, not_applicable. PASS exige exame verified e evidência pertinente; DENY exige achado impeditivo comprovado mesmo se o exame global estiver incompleto. WARNING exige ressalva fundamentada; quando exame insuficiente, preservar a ressalva como achado e resultado indeterminado, salvo DENY comprovado. Não aplicável exige motivo e não admite PASS. Não confundir estado operacional completed com resultado pass.

### Contagem e projeção

activity conta roundIds distintos com acionamento, acionamentos por estado, operações nativas efetivamente iniciadas, probes iniciados e análises internas iniciadas; tentativas recusadas são separadas. O contador de orçamento de processos existente é reserva/tentativa, não comprovação de spawn. Registrar eventos do executor e não inferir início pelo contador de orçamento.

Por tipo de unidade, coverage registra scope, eligible, notApplicable, applicabilityUnknown, submitted, examined, skipped, examinationUnknown. Skipped é unidade elegível comprovadamente não examinada por exclusão/omissão registrada, não ausência de achado. Expor contagens comprovadas separadas dos totais desconhecidos; total exato null quando não demonstrável. Resultados consolidados por unidade elegível: deny prevalece sobre indeterminação, warning e pass; sem DENY, lacuna material prevalece sobre warning/pass; warning prevalece sobre pass. Conflito de evidência impede PASS e deve ser registrado; DENY comprovado não é apagado. Resolução posterior exige referência à observação original, justificativa e prova, preservando histórico. Projeção não constitui decisão HOM-005. Achados distintos são identificados por inspetor, regra, unidade, localização e identidade sanitizada; ocorrências repetidas continuam no histórico.

Exemplo: 24 arquivos elegíveis, 24 submetidos, 20 comprovadamente examinados, quatro com exame desconhecido. Entre os 20, 18 PASS, um DENY, um WARNING; quatro UNDETERMINED. Exibir examinados comprovados 20, total efetivo desconhecido, não afirmar quatro ignorados. Segunda rodada sobre os mesmos quatro arquivos aumenta atividade, não o denominador de 24. Não somar dependências a arquivos.

### Limites e persistência

Preservar os limites vigentes: inventário até 4096 entradas, até três análises complementares, escopo complementar até 12 caminhos, orçamento compartilhado de processos e bytes, orçamento agregado padrão de evidências de 8 MiB por EvidenceStore de inspeção. Não aumentar limites para acomodar o ledger. Proposta: fragmentar registros por acionamento e tipo de unidade, com índice privado de referências SHA-256; limitar cardinalidades de dependências, observações e bytes totais por orçamento explícito a ratificar em COV-001. Ao exceder limite, registrar incompletude e impedir prova de cobertura integral, nunca truncar silenciosamente. Validar esquema fechado, integridade, unicidade, relações, contadores derivados e pertinência da evidência independentemente do produtor. O formato exato de fragmentação, limites adicionais e regras por ferramenta são decisões pendentes de ratificação, não autorização para modificar a política.

### Casos mínimos de aceite do desenho

Zero elegíveis comprovado; aplicabilidade desconhecida; tentativa recusada sem spawn; scan interrompido; saída agregada sem prova individual; achado impeditivo com cobertura parcial; duplicação de unidade; conflito entre rodadas; configuração alterada; referência inexistente; evidência adulterada; limite excedido; migração de zero legado com basis unknown. Todos devem preservar distinção entre observação, cobertura e veredito.

## Semântica proposta por inspetor (COV-004/005)

Os critérios abaixo são requisitos futuros, não capacidades comprovadas dos adaptadores atuais. DENY local exige regra impeditiva explícita, versionada e evidência verificável; um match nativo não é automaticamente violação institucional. Sem regra impeditiva ratificada, conservar achado e ressalva ou indeterminação.

| Inspetor | Unidade e prova necessária para PASS local | Achado e tratamento |
|---|---|---|
| ClamAV | Arquivo, saída individual OK, escopo reconciliado, base e limites efetivos comprovados | FOUND vinculado ao arquivo; DENY somente conforme regra impeditiva aplicável |
| YARA | Arquivo, comprovação de execução integral das regras aplicáveis | Match identificado por regra e caminho; severidade depende de regra; saída vazia não prova exame |
| OSV | Dependência identificada por ecossistema, nome, versão e origem; consulta comprovada à base aplicável | Vulnerabilidade identificada e vinculada à versão; não prova explorabilidade; manifesto sem dependências comprovadas pode ser não aplicável |
| Gitleaks | Arquivo elegível, exame comprovado pelas regras e filtros efetivos | Indicador sanitizado; não comprova credencial válida; nunca persistir segredo, match bruto ou fingerprint derivado do segredo |
| Retire.js | Biblioteca identificada, versão e arquivo de origem, consulta comprovada à base | Componente vulnerável; não prova exploração; biblioteca não reconhecida permanece desconhecida quando pertinente |
| Semgrep | Arquivo e conjunto de regras/linguagens aplicáveis efetivamente executados, sem erro ou exclusão não resolvida | Match por check_id e localização; não prova fluxo explorável; erro de parse ou execução impede PASS no escopo afetado |
| COVIL AST | Arquivo/segmentos suportados, parse e travessia completos dentro dos limites, comparação com manifesto | Referência literal não declarada verificável conforme regra HOM-005 vigente; alias/dinâmica não resolvida permanece limitação |
| Text | Arquivo textual elegível, UTF-8 válido e aplicação integral do dicionário | Indicador contextual gera ressalva, nunca DENY ou classificação etária por palavra isolada |

Os parsers externos atuais de YARA, OSV, Gitleaks, Retire.js e Semgrep normalizam principalmente achados, não provam exame individual. AST/Text incrementam examined antes de concluir análise; AST pode incrementar skipped depois de examined em falha de parser. COV-005 deve substituir essa ambiguidade por observações mutuamente consistentes, registrar segmentos omitidos, limites e falhas de parse, sem alterar silenciosamente resultados legados. O texto usa dicionário versionado, não análise multimodal. Nenhum PASS local significa software seguro.

## Limites e fragmentação propostos para ratificação

Correção de precisão: EvidenceStore usa por padrão 8 MiB agregados de bytes únicos por instância, não 8 MiB por arquivo. Preservar esse teto; fragmentação não cria orçamento novo. Proposta inicial: índice de até 256 KiB, fragmentos de até 256 KiB cada, até 32 fragmentos por inspeção, todos debitados do mesmo orçamento agregado junto com evidências nativas. Limites de 4096 arquivos por inventário, 4096 unidades adicionais por inspetor para dependências/bibliotecas, 1024 achados por acionamento, até 64 referências por registro e até 4 rodadas autorizadas (inicial mais três complementares). Esses tetos são propostas conservadoras, não capacidade garantida; o limite de bytes prevalece. Referenciar caminho/hash pelo identificador de inventário, evitando repetição de caminhos longos. Validar índice, ordem, unicidade, tamanho e hash de cada fragmento antes de consolidar; proibir referências circulares e externas. Publicar índice somente após persistência íntegra dos fragmentos; falha deve deixar estado incompleto, sem apagar evidência anterior nem reiniciar orçamento. Testar pior caso de caminhos, cardinalidade, deduplicação, falta de espaço e interrupção. Caso o teto impeça cobertura integral de pacote admissível, registrar limitação e submeter eventual mudança de orçamento à gestão, sem ampliar automaticamente.

## Encerramento da especificação

A proposta de desenho, critérios por inspetor e limites está pronta para revisão da gestão. Permanecem decisões de ratificação: identidade do ledger, precedência local, limites adicionais e regras impeditivas por ferramenta. Não confundir aprovação do desenho com alteração da política 1.2, aprovação de pacote ou homologação operacional. COV-001 deve começar por schema e testes de contrato, após ratificação, sem modificar adaptadores até aceite do contrato.

## Complemento ratificado COV-004

Os [critérios finais de cobertura externa](cov-004-acceptance.md) detalham o gate de evidência, classificação local e aceite limitado da etapa, sem alterar a política 1.2. As referências históricas de estado acima descrevem a revisão em que foram escritas; não são o estado atual.
