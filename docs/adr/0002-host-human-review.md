# ADR 0002 — Inspeção automatizada e homologação pelo host

Status: aprovado.

COVIL Inspect inspeciona; o distribuidor homologa. HOM-005 consolida e encaminha o parecer automatizado, evidências e recomendações. Não mantém fila de analistas humanos nem aguarda revisão. O host conduz eventual revisão humana assistida em ambiente isolado e registra decisão separada, vinculada ao hash do VLG e do parecer original. Não altera o relatório nem sua assinatura. approved indica conformidade com política automatizada, não autorização de distribuição; rejected indica falha de admissão; review_required indica questão elegível para revisão humana; undetermined indica insuficiência técnica/operacional. Suspeita material não esclarecida continua rejeição; falha operacional não é infração do desenvolvedor. Nenhum desses três últimos estados autoriza distribuição automaticamente. Análise dinâmica automatizada é extensão opcional futura; ausência de teste obrigatório impede aprovação.

Roadmap: HOM-001 fundação; HOM-002 ingestão, integridade e autenticidade; HOM-003 inspeção estática; HOM-004 semântica; HOM-005 consolidação e encaminhamento; HOM-006 assinatura institucional; HOM-007 API de integração com distribuidores.
