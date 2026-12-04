# Laudo

Resultado canônico: SDP assinado nativamente com Ed25519, perfil org.covil.inspect 0.1. Arquivos obrigatórios sdp.json, integrity.json, signature.json, report.json; evidence/, inspectors/, behavior/ e recommendations.json quando aplicáveis. Não duplicar VLG por padrão nem criar assinatura paralela. Todos os pareceres finais, inclusive rejeitados e inconclusivos, são assinados. Identidade institucional registrada na CA.

Reportar SHA-256 dos bytes exatos do VLG e inventário quando disponível, política e hash, versões de ferramentas/modelo/prompt, início/fim, observação e atualidade de cada evidência, cobertura, achados, limitações, classificação sugerida, status e veredito. Laudo representa período específico, não garantia permanente. Verificador valida SDP, inventário, assinatura, perfil, identidade/papel institucional e estado atual da chave CA, e vinculação ao objeto exato. Não depende da disponibilidade do Inspect para verificar artefato, mas depende da atualidade da confiança CA.

## Compatibilidade e emissão

A assinatura final depende da emissão HOM-006 e de chave autorizada; parecer local não assinado não é laudo SDP assinado. A evolução [COV](coverage-evolution.md) prevê novos indicadores sem modificar retroativamente os laudos existentes.
