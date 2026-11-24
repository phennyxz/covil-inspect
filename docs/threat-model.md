# HOM-001 — Modelo de ameaças

## Ativos e agentes
Ativos: pacote original e hashes, dados privados dos remetentes, credenciais do serviço, evidências, integridade dos relatórios e confiabilidade das decisões de distribuição. O autor controla integralmente os bytes do VLG, inclusive código e comentários que chegam ao Gemini. A CA é uma fonte de confiança sobre chaves, não um árbitro de código.

| Risco | Mitigação planejada |
|---|---|
| ZIP bomb, traversal, links, ambiguidades e entradas duplicadas | Limites pré-extração; parsing único; nomes canônicos; falha fechada |
| Substituição do pacote após análise | Quarentena, SHA-256 sobre bytes exatos, leitura por digest |
| Assinatura reutilizada ou chave revogada | Validação SDP Ed25519 e consulta ao estado CA; separação de domínios |
| Código deliberadamente ofuscado / não inspecionável | AST, sinais determinísticos, evidências e rejeição pela política baseline |
| Intenções difusas ou comportamento incoerente | Comparação do propósito e manifesto com o comportamento identificável |
| APIs indevidas, fuga do host, exfiltração | Regras estáticas e futura análise dinâmica, política deny-by-default |
| Prompt injection no conteúdo do pacote | Tratar código e metadados como dados, sem ferramentas/segredos ao modelo |
| Falsos positivos por IA | Decisão baseada em evidências, revisão pelo host para questões elegíveis; suspeita material não esclarecida implica rejeição |
| Serviços CA/IA indisponíveis | Falha inconclusiva, não aprovação implícita |
| Execução hostil | Nenhuma execução no pipeline obrigatório; eventual execução pelo host ou inspetor dinâmico opcional exige isolamento especializado descartável |
| Exaustão de custos, CPU, memória ou tokens | Quotas, orçamentos, timeouts, idempotência |
| Falsificação de relatório | Proveniência e hashes; assinatura própria somente em HOM-006 |

**Distinções:** minificação não é automaticamente ofuscação; mera hipótese do Gemini não prova intenção. Rejeição de pacote não é banimento automático de conta. Inspeção aprovada não garante ausência de vulnerabilidades.
