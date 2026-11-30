# Implementação

A primeira versão funcional prioriza execução local Linux por CLI; a HOM-007 integra instalação e operação local. A arquitetura online permanece planejada como evolução futura. Local não significa offline e não altera os contratos de inspeção.

HOM-001: documentação e contratos. HOM-002: ingestão limitada, quarentena, ZIP seguro, SDP/VLG, assinatura e CA; testes adversariais. HOM-003: oito inspetores, evidências normalizadas, bateria de 14 controles e aceite operacional real no Xubuntu. HOM-004: implementação local do adaptador Vertex AI/Gemini, contexto sanitizado, saída estruturada, operações complementares limitadas e budget; validação real do operador ainda pendente. HOM-005: motor de política e encaminhamento. HOM-006: SDP assinado, identidade institucional e verificação independente. HOM-007: interface local, configuração, dependências, armazenamento, instalação e validação desktop. Não implementar HOM-005+ nesta etapa.

Cada etapa exige testes de sucesso, falha e limites antes de aceite. Fixar contratos upstream, versões/licenças de ferramentas e regras; medir CPU/RAM/tempo/tokens/custo; validar retenção local; cotas e retries distribuídos apenas na evolução online. Não provisionar infraestrutura antes de necessidade demonstrada. Nenhuma aprovação operacional até validação integral. Esta entrega é exclusivamente documental.

Adotar últimas versões estáveis compatíveis de ferramentas e bibliotecas, fixadas por release e atualizadas mediante testes. Gemini: selecionar modelo estável com boa capacidade lógica e de análise de código, multimodalidade e suporte aos contratos estruturados, priorizando qualidade/custo, sem exigir geração mais recente. Dimensionar recursos locais por testes; containers cloud apenas na evolução online.
