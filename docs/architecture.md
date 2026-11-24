# HOM-001 — Arquitetura

## Contratos de origem
SDP Core 0.1 governa ZIP, sdp.json, integrity.json e signature.json opcional; COVIL Game Spec governa manifest.json, capacidades, ciclo de vida e runtime. VLG canônico utiliza SDP Core 0.1. Não duplicar hashes, inventários ou alterar o VLG original.

A COVIL CA mantém vínculos identidade ↔ chave pública e estado das chaves; não homologa conteúdo. Jogai ou qualquer outro distribuidor emite autorização de distribuição própria em envelope externo, de acordo com COVIL Game Spec ADR 0009. A assinatura do relatório de inspeção (fase HOM-006) é uma declaração distinta da autorização de distribuição.

## Pipeline incremental
1. Recebimento com autenticação, quotas, limite de tamanho, hash SHA-256 dos bytes exatos e armazenamento privado de quarentena; não extrair em API pública.
2. Verificação estrutural SDP/VLG em worker isolado: caminhos, colisões, entradas ZIP, limitações de expansão, schemas, inventário SHA-256 e consistência entre os manifestos. Utilizar vetores e contratos das especificações existentes.
3. Verificar assinatura Ed25519 do desenvolvedor e estado da chave na COVIL CA, conforme política do distribuidor; indisponibilidade não produz aprovação.
4. AST e análise determinística: imports, APIs, navegação, rede, eval, import dinâmico, dependências, permissões, indicadores de ofuscação e evidências reproduzíveis.
5. Vertex AI/Gemini: análise semântica consultiva, entrada considerada hostil, prompts/versionamento fixos, saída estruturada e validação independente; nenhuma credencial, ferramenta de publicação ou autoridade decisória.
6. HOM-005: consolidação e encaminhamento de parecer automatizado ao distribuidor; revisão humana assistida é responsabilidade do host, fora do serviço. Análise dinâmica automatizada é extensão opcional futura, nunca presumida executada.
7. Motor de política determinístico: consolidação e relatório versionado com provenance, hashes, limitações e status de cada verificação.
8. HOM-006: assinatura institucional em formato e algoritmo avaliados, vinculada à identidade na CA, sem alterar o VLG. HOM-007: integração ao fluxo de distribuição.

## Plataforma planejada
Node.js/TypeScript; Cloud Run para orquestração e workers sem privilégios; Cloud Storage para quarentena, evidências e relatórios; Firestore para estados; Cloud Tasks para filas idempotentes; Vertex AI para Gemini; Cloud KMS somente após verificar algoritmo, acesso e contrato de assinatura. Cada worker usa identidade segregada e mínimos privilégios. Não há infraestrutura provisionada na HOM-001.

## Estados
analysisStatus: completed | partial | failed
verdict: approved | rejected | review_required | undetermined

Checks: passed | warning | failed | not_executed | error.
Nenhuma etapa não executada pode ser reportada como concluída. O parecer automatizado não autoriza distribuição. Revisão humana não bloqueia o encerramento da inspeção; o host registra sua decisão separadamente. Análise dinâmica ausente é explicitada; se exigida pela política, impede aprovação.

## Vinculação
packageSha256 = SHA-256 de todos os bytes exatos do ZIP recebido; integritySha256 = SHA-256 dos bytes exatos de integrity.json após leitura segura. O relatório registra versão e SHA-256 da política, ferramentas, prompt/modelo usados, hora e hashes de evidências. Cache exige pacote e política idênticos, ferramentas compatíveis e estado de confiança ainda válido.

## Transporte de resultados (HOM-006/007)
O resultado é um SDP assinado, perfil org.covil.inspect, versão proposta 0.1. API REST transporta e gerencia inspeções; não substitui o artefato portável. Ver ADR 0004.
