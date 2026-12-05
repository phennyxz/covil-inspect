# COV-004 — critérios finais de cobertura externa

Decisão de desenho ratificada na conversa de 2026-12-05. Complementa [coverage-evolution.md](coverage-evolution.md); não altera [policy.md](policy.md), a política 1.2, o contrato InspectorResult ou o schema coverage-ledger/0.1. Não é declaração de aceite do código.

## Três dimensões independentes

1. Atividade: tentativa, probe, execução nativa confirmada, conclusão/falha.
2. Cobertura: aplicabilidade, submissão e exame por unidade vinculada ao inventário.
3. Resultado local: classificação do critério efetivamente comprovado. Não é veredito HOM-005.

Uma execução parcial pode produzir evidência válida. Um achado nativo não prova exame integral, mas não deve desaparecer por falta de cobertura. Zero conhecido não é null; ausência de evidência não é exclusão comprovada.

## Critérios por domínio

| Inspetor | Submissão comprovável | Exame verificável e condições de PASS |
|---|---|---|
| ClamAV | Caminho individual OK/FOUND, execução confirmada | Saída individual reconciliada, base identificada e estável, limites de análise efetivos verificados, nenhum erro/truncamento pertinente. OK sem essas condições não é PASS. |
| YARA | Correspondência individual ou registro explícito de processamento | Arquivo pertinente, conjunto de regras identificado e execução integral comprovada; saída vazia não comprova exame. |
| OSV | Identidade ecossistema/nome/versão/origem em relatório nativo | Consulta offline efetivamente concluída para aquela dependência e base aplicável identificada; inventário de dependências completo é condição distinta. |
| Gitleaks | Achado sanitizado ou registro individual confiável de processamento | Arquivo e regras/filtros efetivos comprovados, sem exclusão ou erro pertinente; não persistir material secreto. |
| Retire.js | Biblioteca/versão/origem reconhecida, inclusive sem campo vulnerabilities no formato 6.1.2 | Consulta à base efetivamente comprovada para a identidade; reconhecimento por nome não certifica bytes da biblioteca. Omissão de vulnerabilities não prova cobertura integral. |
| Semgrep | Caminho em paths.scanned reconciliado com inventário | Regras/linguagens aplicáveis efetivamente executadas, erros e exclusões reconciliados; paths.scanned isoladamente não prova execução de todas as regras. |

Base identificada não significa base atualizada. Limitações de frescor, escopo ou reconhecimento devem permanecer explícitas. Não inventar provas quando o formato nativo não as fornece. Não exigir 100% de cobertura para aceitar a implementação; exigir representação fiel de toda lacuna material.

## Classificação e precedência

- PASS: exame verified, unidade eligible, submissão yes, evidência pertinente e ausência de achado impeditivo ou ressalva no critério examinado.
- WARNING: exame verified e ressalva comprovada, sem critério impeditivo. Se o exame não é comprovado, manter achado e UNDETERMINED.
- DENY: violação de regra impeditiva explicitamente ratificada e versionada, com evidência verificável, mesmo se exame integral desconhecido. Nenhuma nova regra impeditiva externa é ratificada aqui. Não promover match nativo automaticamente a DENY.
- UNDETERMINED: falta de prova, conflito não resolvido, erro ou limite material.
- NOT APPLICABLE: inaplicabilidade demonstrada, motivo registrado; não inferir de saída vazia.

Preservar precedência e histórico definidos no contrato existente. Não confundir achados, quantidade de unidades e número de scans. Contagem examinedKnown representa limite inferior comprovado; examined permanece null se o total não é demonstrável.

## Gate comum de evidência

Somente resultado operacional válido (partial/completed), uma execução nativa concluída e confirmada do mesmo inspetor, com código de saída aceito e coincidente, relatório interpretável e escopo reconciliado podem sustentar nova submissão. Falha pode conservar diagnóstico e observação nativa, mas não promover cobertura. Exclusão só comprova não exame se explícita, sem conflito de caminho ou erro pertinente. A prova de exame requer condições adicionais da tabela; não usar apenas o gate de submissão. Referências privadas devem ser verificáveis por hash, e achados devem ser vinculados a identidade sanitizada e evidência. Aceitação independente e consumo institucional continuam COV-008.

## Aceite limitado da etapa

- Implementar gates e critérios por ferramenta no motor atual; registrar limitações reais sem ampliar orçamento, instalar novos scanners ou alterar política.
- Testar resultado inválido, erro, relatório incompleto, ausência de achado, match, exclusão, reconciliação e repetição; não criar PASS/DENY artificial para satisfazer teste.
- Estender a bateria existente de 18 controles para confrontar observações e contadores com a prova disponível; verificar resultados locais permitidos.
- Registrar revisão, CI e controles reais. Os 18 cenários operacionais foram aprovados cumulativamente nas revisões 8f4cadb e 25a47be, não em uma única execução integral da revisão final. CI #386: 267 testes, 263 aprovados, 4 ignorados, 0 falhas. Semgrep funcionou nos controles sintéticos; falha anterior no pacote original ainda não foi retestada.
- A entrega não inclui homologação positiva, mudança de UI, novos scanners ou integração de IA. COV-005 e posteriores preservam seus escopos.
