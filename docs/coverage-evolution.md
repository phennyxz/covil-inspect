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
