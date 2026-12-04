# Política

Política atribuída pelo serviço, versionada e identificada por hash. Se não podemos compreender, não podemos confiar. Rejeitar integridade inválida, assinatura obrigatória inválida, capacidade não declarada confirmada, ofuscação deliberada, código comprovadamente não inspecionável, intenção funcional difusa/incoerente comprovada ou fuga de isolamento confirmada. Minificação por si só não é ofuscação. Suspeita sem comprovação, falha operacional e cobertura insuficiente não equivalem a infração; sem critério de rejeição estabelecido, resultado inconclusivo. Não aprovar com verificações obrigatórias incompletas.

analysisStatus: completed, partial, failed. verdict: approved, rejected, review_required, undetermined. Approved significa conformidade com política automatizada, não autorização de distribuição. Review_required encaminha questão elegível para revisão humana do distribuidor; Inspect encerra seu trabalho. Undetermined indica insuficiência de escopo ou operacional. Rejeição do pacote não bane desenvolvedor automaticamente. Análise dinâmica automatizada é extensão futura, não requisito MVP. Distribuidor registra decisão separada vinculada ao hash do pacote e laudo, sem modificar laudo original.

Precedência normativa: rejeição comprovada; insuficiência operacional/cobertura obrigatória; questão elegível para revisão humana; requisitos obrigatórios satisfeitos; caso residual inconclusivo. Ver hom-005.md.

## Limites da implementação vigente

Os critérios acima são objetivos normativos. A implementação só automatiza rejeições cuja prova está definida em [HOM-005](hom-005.md). A evolução [COV](coverage-evolution.md) não altera a política 1.2 nem autoriza aprovação por ausência de achados.
