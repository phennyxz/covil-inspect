# ADR 0003 — Assinatura institucional de pareceres (HOM-006)

Status: decisão arquitetural aprovada; implementação pendente.

COVIL Inspect possui identidade institucional própria registrada na COVIL CA. Assina pareceres com Ed25519, em domínio exclusivo proposto `COVIL-INSPECT-REPORT-v1\n` (LF literal na mensagem criptográfica), separado de SDP e autorização de distribuição. O relatório vincula SHA-256 do VLG original, inventário quando disponível, política, evidências, resultados, limitações e data. A assinatura cobre os bytes exatos do relatório final, sem campo de assinatura circular; envelope destacado identifica algoritmo, keyId, versão e assinatura. Contrato de serialização e vetores interoperáveis serão definidos antes da implementação.

A CA fornece identidade, chave pública e estado; não assina pareceres nem certifica conteúdo. O verificador confere assinatura, hash do pacote, identidade institucional autorizada e validade/frescor da confiança na CA. Verificação não exige consultar Inspect; verificação offline depende de evidência de confiança válida e não garante ausência de revogação posterior. Assinatura não implica aprovação: pareceres rejeitados, inconclusivos e sujeitos a revisão também podem ser assinados.

Chave privada não exportável quando infraestrutura compatível permitir; avaliar suporte real a Ed25519 no KMS antes de selecionar provedor. Segregar identidade de assinatura, aplicar mínimo privilégio, auditar operações e definir rotação, revogação e recuperação. Não substituir silenciosamente algoritmo. Não alterar VLG ou assinatura do desenvolvedor. Revisão humana e autorização do distribuidor permanecem documentos independentes.

Aceitação: contrato de bytes e envelope, vetores positivos e negativos, verificação independente, adulteração de pacote/relatório, chave desconhecida/revogada, indisponibilidade CA, rotação e falhas de assinatura. Nenhuma alegação de assinatura operacional antes da validação.
