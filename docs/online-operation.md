# Evolução futura — operação online

Fora do escopo da V1 desktop.

Dois serviços Cloud Run com escala a zero: API autenticada e portal web no mesmo serviço; worker isolado executa HOM-002 a HOM-006. Firestore para estado/cotas, Cloud Tasks para fila idempotente, Cloud Storage privado para quarentena/evidências/laudos, Vertex AI, COVIL CA e KMS conforme contratos anteriores. Firebase Authentication com validação de tokens e UID do remetente; IAM e identidades de serviço para comunicação interna.

## API

POST /v1/inspections recebe VLG; GET /v1/inspections/{id} consulta estado; GET /v1/inspections/{id}/result entrega SDP; GET /v1/policies consulta políticas. Processamento assíncrono. Estados received, queued, processing, issuing, completed e failed para falha operacional irrecuperável, independentes de analysisStatus e verdict. Completed exige laudo assinado e autoverificado. Isolamento por remetente, idempotência e cotas atômicas.

Uma análise por SHA-256 exato por usuário gratuito em janela móvel de 72 horas. Consultas e downloads não consomem cota; retries de infraestrutura não criam nova inspeção nem reiniciam orçamento. Até três operações complementares internas. Sem plano pago no MVP.

## Retenção inicial

VLG: sete dias após encerramento; temporários: até término do processamento; evidências internas: 30 dias; SDP: 90 dias; metadados/histórico: 365 dias. Prazos configuráveis; histórico indica indisponibilidade após expiração do laudo. Evidências incluídas no SDP seguem retenção do próprio pacote. Aplicar exclusão e isolamento conforme security.md.

## Portal web

Interface independente para pessoas e API para integrações como Jogai, compartilhando backend, autenticação, políticas e cotas. Escopo mínimo: apresentação (/), cadastro (/register), login (/login), painel (/dashboard), upload VLG com aceite explícito dos termos (/submit), histórico (/inspections), detalhe e download (/inspections/{id}), conta (/account), documentação (/docs), políticas (/policies), termos (/terms) e privacidade (/privacy). Rotas propostas para implementação. Exibir andamento, veredito, achados, limitações e classificação sugerida quando disponíveis; SDP assinado permanece laudo canônico. Não oferecer escolha de ferramentas ou alteração de política. Proteger páginas e recursos privados por autorização no servidor. Indicar limites, expiração e falhas sem expor segredos.

## Aceite

Testar autenticação, isolamento, upload limitado, aceite de termos, concorrência de cotas, idempotência, retries, estados, expiração, download autorizado e fluxo completo pelo portal e API. Dimensionar após medições; validar limites de transporte Cloud Run e estratégia de upload antes de implantação. Nenhuma infraestrutura provisionada nesta etapa documental.

## Complementos de integração

GET /v1/inspections: histórico paginado e isolado por remetente. Submissão repetida do mesmo hash dentro da janela retorna referência existente. Validar transporte de 64 MiB; se necessário, upload direto ao Cloud Storage com autorização temporária restrita e confirmação de tamanho/hash pelo servidor antes de aceitar inspeção. Usar transações, posse temporária com proteção contra workers obsoletos e operações idempotentes para impedir duplicação de cota, execução concorrente, reinício de orçamento e publicação de múltiplos laudos. Ver implementation.md para critérios de seleção de versões, modelo e dimensionamento.
