# Implementação

A primeira versão funcional prioriza execução local Linux por CLI; a HOM-007 será revista para instalação e operação local. A arquitetura online permanece planejada como evolução futura. Local não significa offline e não altera os contratos de inspeção.

HOM-001: documentação e contratos. HOM-002: ingestão limitada, quarentena, ZIP seguro, SDP/VLG, assinatura e CA; testes adversariais. HOM-003: ferramentas fixas, evidências normalizadas, cache e medições. HOM-004: Gemini estruturado, proteção contra injeção, dispatcher e três análises adicionais. HOM-005: motor de política e encaminhamento. HOM-006: SDP assinado, identidade institucional e verificação independente. HOM-007: API, portal web, quotas, armazenamento, fila e implantação.

Cada etapa exige testes de sucesso, falha e limites antes de aceite. Fixar contratos upstream, versões/licenças de ferramentas e regras; medir CPU/RAM/tempo/tokens/custo; validar retenção e janela/retries de quota aprovados na HOM-007 antes de produção. Não provisionar infraestrutura antes de necessidade demonstrada. Nenhuma aprovação operacional até validação integral. Esta entrega é exclusivamente documental.

Adotar últimas versões estáveis compatíveis de ferramentas e bibliotecas, fixadas por release e atualizadas mediante testes. Gemini: selecionar modelo estável com boa capacidade lógica e de análise de código, multimodalidade e suporte aos contratos estruturados, priorizando qualidade/custo, sem exigir geração mais recente. Containers: menor CPU/RAM suficiente demonstrada por testes, sem comprometer limites e segurança.
