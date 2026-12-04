# Implementação

A primeira versão funcional prioriza execução local Linux por CLI; a HOM-007 integra instalação e operação local. A arquitetura online permanece planejada como evolução futura. Local não significa offline e não altera os contratos de inspeção.

HOM-001: documentação e contratos. HOM-002: ingestão limitada, quarentena, ZIP seguro, SDP/VLG, assinatura e CA; testes adversariais. HOM-003: oito inspetores, evidências normalizadas, bateria de 14 controles aceita; validação operacional integral no Xubuntu ainda pendente. HOM-004: camada contextual procedural independente de provedor, Gemini/Vertex principal, Ollama local em contingência experimental, seleção determinística, instruções versionadas, contexto fail-closed, saída estruturada e orçamento global; aceite V1 da gestão como coleta e organização de subsídios, sem homologação cognitiva irrestrita. HOM-005: implementação inicial do consolidator determinístico versionado em `docs/hom-005.md`; V1 aceita pela gestão, sem aprovação automática real. HOM-006: SDP assinado, identidade institucional e verificação independente. HOM-007: instalação, configuração, dependências, armazenamento e interface desktop local; CLI de inspeção ainda pendente. HOM-006 V1 aceita; HOM-007 em revisão operacional.

Cada etapa exige testes de sucesso, falha e limites antes de aceite. Fixar contratos upstream, versões/licenças de ferramentas e regras; medir CPU/RAM/tempo/tokens/custo; validar retenção local; cotas e retries distribuídos apenas na evolução online. Não provisionar infraestrutura antes de necessidade demonstrada. Nenhuma aprovação operacional até validação integral. Cada entrega deve corresponder ao escopo autorizado e incluir validação proporcional, evidências e atualização documental.

Adotar últimas versões estáveis compatíveis de ferramentas e bibliotecas, fixadas por release e atualizadas mediante testes. Gemini: selecionar modelo estável com boa capacidade lógica e de análise de código, multimodalidade e suporte aos contratos estruturados, priorizando qualidade/custo, sem exigir geração mais recente. Dimensionar recursos locais por testes; containers cloud apenas na evolução online.

## Prioridade atual

Executar [COV-001–010](coverage-evolution.md) antes de ampliar funcionalidades ou repetir análise cognitiva paga. Os aceites históricos permanecem válidos para seus respectivos escopos.
