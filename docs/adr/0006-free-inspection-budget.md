# ADR 0006 — Limites da inspeção gratuita

Status: aprovado; implementação pendente.

Uma análise por objeto remetido por semana por usuário free. A unidade de objeto é proposta como SHA-256 dos bytes exatos do VLG; a definição de janela semanal (calendário ou móvel) e tratamento de falhas/reenvios ainda devem ser definidos. Não interpretar automaticamente como limite global de um objeto distinto por semana; eventual limite agregado não foi aprovado.

A análise gratuita inclui rodada fixa padrão de inspetores e análise estática semântica Gemini ao final. Gemini pode solicitar até três análises adicionais individuais por ferramentas autorizadas no total, não três rodadas. Solicitações fora do escopo definido ou questões não resolvidas dentro da cobertura e orçamento resultam em undetermined (inconclusivo), salvo critério independente de rejeição já estabelecido. Preservar rejeições conclusivas e revisão humana elegível pelo host; não confundir falta de cobertura com prova de violação. Registrar limites, pedidos, resultados e lacunas no laudo SDP. Sem escalonamento pago automático.

Planos pagos, ampliação de capacidades e análises especiais subsidiadas por pagamento ficam para decisão futura. Limites de tokens, tempo, custo e recursos continuam necessários e configuráveis. Aplicar quotas atomicamente e garantir idempotência; política de reenvio e reutilização deve respeitar a quota aprovada.

## Interface do remetente
O usuário free apenas submete o objeto para avaliação ou não o submete. Não seleciona ferramentas, etapas, prompts, parâmetros de inspeção ou análises complementares. A rodada fixa é definida internamente pelo serviço; Gemini decide se solicita até três análises adicionais, sujeitas à validação e execução pelo orquestrador. Consultar estado e recuperar laudo não constitui nova solicitação de análise. A política aplicável é atribuída pelo serviço, não escolhida pelo remetente free.
