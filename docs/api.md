# API — evolução online

Fora da V1 desktop.

REST autenticada assíncrona proposta: POST /v1/inspections (VLG), GET /v1/inspections/{id} (estado), GET /v1/inspections/{id}/result (SDP canônico), GET /v1/policies (informativo); webhook opcional. Isolamento por remetente, idempotência, quotas atômicas e contabilização. Desenvolvedor ou distribuidor pode ser remetente. Usuário free apenas submete objeto ou não; consulta estado e recupera laudo sem nova análise. Uma análise por objeto exato (SHA-256) a cada 72 horas por usuário free. Janela móvel de 72 horas; retries de infraestrutura não criam nova inspeção nem reiniciam orçamento. Ver [operação online](online-operation.md). Sem planos pagos ou escalonamento pago automático no MVP.

GET /v1/inspections lista histórico paginado do remetente. Submissão repetida do mesmo hash na janela retorna referência existente. Recepção incompleta ou acima do limite de entrada é recusada antes de criar inspeção; não emitir laudo sem hash integral.
