# Arquitetura

Entrada exclusiva VLG conforme COVIL Game Spec e SDP Core aplicável; preservar bytes originais. COVIL CA fornece identidade e estado das chaves, não certifica conteúdo. Inspect verifica assinatura e emite parecer; distribuidor verifica laudo, homologa e emite autorização externa conforme Game Spec ADR 0009. Não há integração GitHub, build ou publicação.

Dois serviços Cloud Run escaláveis a zero: API autenticada com Firebase Authentication e portal web, e worker isolado com CLIs sequenciais. Cloud Tasks para fila idempotente, Cloud Storage privado para quarentena/evidências/laudos, Firestore para estados e quotas, Vertex AI para Gemini, Cloud KMS para assinatura Ed25519 após validação de compatibilidade. Núcleo Node.js/TypeScript independente da nuvem, adaptadores externos. Identidades segregadas e privilégio mínimo. Dimensionamento mínimo suficiente por medição, com margem de segurança.

Contratos: https://github.com/phennyxz/covil-game-spec ; https://github.com/phennyxz/SDP-Self-Declared-Digital-Package-Standard ; https://github.com/phennyxz/covil_ca . Fixar versões antes de implementar.
