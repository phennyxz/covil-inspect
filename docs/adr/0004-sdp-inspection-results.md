# ADR 0004 — SDP como unidade de intercâmbio de resultados

Status: aprovado; schema e implementação pendentes.

Perfil proposto org.covil.inspect 0.1, mantido em covil-inspect, sobre SDP Core vigente adotado pelo projeto. Reutilizar sdp.json, integrity.json e signature.json nativos; assinatura institucional Ed25519 obrigatória para entrega final. report.json obrigatório; evidence/, inspectors/, behavior/ e recommendations.json conforme conteúdo disponível e política de divulgação. Inventariar todos os arquivos conforme SDP. Não criar assinatura redundante nem domínio próprio. Validar perfil autenticado e papel institucional do signatário.

report.json vincula SHA-256 dos bytes exatos do objeto inspecionado, política, evidências, limitações e parecer. Não incluir novamente o VLG original por padrão. Preservar bytes originais e assinatura do desenvolvedor. Laudo não é autorização de distribuição. Revisão humana permanece documento separado do host.

HOM-007: API REST autenticada assíncrona para submissão do VLG original, consulta de estado e recuperação do SDP final; endpoint proposto GET /v1/inspections/{id}/result. Substitui endpoints separados de relatório e assinatura como entrega canônica. Notificação opcional indica disponibilidade, não substitui verificação. Isolamento por distribuidor, autorização de acesso, limites e idempotência. Reutilização de evidências não permite vazamento entre distribuidores; verificar política, versões e frescor. Falha de assinatura não entrega resultado como final autenticado. Definir schema, limites, retenção e contrato HTTP antes de implementar.
