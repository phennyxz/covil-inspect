# Arquitetura

## Prioridade Local First

A primeira versão funcional será um software desktop executado localmente em Linux, operado pela interface desktop local e CLI de diagnóstico, com armazenamento, quarentena e processamento locais. A execução local não implica funcionamento offline: COVIL CA e o Gemini/Vertex principal permanecem integrações necessárias; Ollama local é contingência HOM-004 sujeita à homologação cognitiva. A HOM-007 integra CLI, configuração, dependências, armazenamento e instalação. A interface desktop já existe e está em revisão; a CLI de submissão permanece pendente. Os contratos HOM-002 a HOM-006 continuam vigentes. A arquitetura online abaixo permanece como evolução futura; autenticação remota, portal, cotas e filas distribuídas não integram a primeira versão local.

Entrada exclusiva VLG conforme COVIL Game Spec e SDP Core aplicável; preservar bytes originais. COVIL CA fornece identidade e estado das chaves, não certifica conteúdo. Inspect verifica assinatura e emite parecer; distribuidor verifica laudo, homologa e emite autorização externa conforme Game Spec ADR 0009. Não há integração GitHub, build ou publicação.

## Núcleo local

CLI, núcleo Node.js/TypeScript, armazenamento privado local, ferramentas isoladas e adaptadores CA, Gemini/Vertex, Ollama local opcional e assinatura. HOM-004 usa procedimentos institucionais independentes de provedor; Ollama não homologado é apenas experimental. Processamento sequencial, sem cotas ou autenticação remota.

## Evolução online (fora da V1)

Ver [operação online](online-operation.md).

Dois serviços Cloud Run escaláveis a zero: API autenticada com Firebase Authentication e portal web, e worker isolado com CLIs sequenciais. Cloud Tasks para fila idempotente, Cloud Storage privado para quarentena/evidências/laudos, Firestore para estados e quotas, Vertex AI para Gemini, Cloud KMS para assinatura Ed25519 após validação de compatibilidade. Núcleo Node.js/TypeScript independente da nuvem, adaptadores externos. Identidades segregadas e privilégio mínimo. Dimensionamento mínimo suficiente por medição, com margem de segurança.

Contratos: https://github.com/phennyxz/covil-game-spec ; https://github.com/phennyxz/SDP-Self-Declared-Digital-Package-Standard ; https://github.com/phennyxz/covil_ca . Fixar versões antes de implementar.
