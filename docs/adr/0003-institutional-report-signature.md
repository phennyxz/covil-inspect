# ADR 0003 — Assinatura institucional de pareceres (HOM-006)

Status: aprovado, revisado para utilizar SDP nativo; implementação pendente.

Inspect possui identidade institucional própria na COVIL CA. O resultado é um SDP assinado com Ed25519 conforme SDP Core, incluindo inventário e perfil org.covil.inspect. Não criar domínio criptográfico próprio nem assinatura destacada redundante do report.json. Verificar assinatura SDP, inventário integral, perfil autenticado, identidade institucional autorizada, estado/frescor da chave e hash do objeto inspecionado. Assinar todos os pareceres finais, inclusive rejeitados e inconclusivos. A CA não certifica conteúdo. Verificação independente de Inspect é possível com material de confiança válido; offline não garante ausência de revogação posterior.

Segregar chave de assinatura, mínimo privilégio, auditoria, rotação e revogação; validar suporte Ed25519 do KMS antes de escolher provedor. Testar vetores SDP, adulteração, perfil incorreto, identidade incorreta, revogação, rotação e falhas. Não modificar o VLG original. Ver ADR 0004.
