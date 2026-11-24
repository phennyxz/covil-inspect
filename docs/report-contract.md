# HOM-001 — Contrato conceitual de relatório v0.1

O JSON de inspeção será produzido por etapa futura; o exemplo não é resultado real nem documento assinado. O relatório está ligado ao SHA-256 dos bytes exatos do VLG, à política versionada e às evidências. Um pacote alterado exige novo resultado. HOM-006 utiliza assinatura nativa SDP do inventário do pacote de resultado, com identidade institucional na CA; ver ADR 0004.

```json
{
  "schemaVersion": "0.1",
  "reportId": "00000000-0000-4000-8000-000000000001",
  "packageSha256": "<sha256 dos bytes exatos do VLG>",
  "integritySha256": "<sha256 do integrity.json, quando obtido>",
  "gameId": "br.jogai.inrun",
  "gameVersion": "1.0.0",
  "policyId": "covil-inspect/baseline",
  "policyVersion": "0.1",
  "policySha256": "<sha256 da política efetivamente aplicada>",
  "analysisStatus": "partial",
  "verdict": "review_required",
  "checks": {
    "integrity": "passed",
    "developerSignature": "passed",
    "manifestCoherence": "passed",
    "staticAnalysis": "warning",
    "semanticAnalysis": "warning",
    "dynamicAnalysis": "not_executed"
  },
  "findings": [
    {
      "id": "finding-1",
      "severity": "high",
      "category": "human_review_needed",
      "file": "game.js",
      "line": 147,
      "description": "Questão funcional que exige observação humana, sem violação impeditiva comprovada",
      "source": "static_analysis",
      "evidenceRefs": ["evidence-1"]
    }
  ],
  "evidence": [{"id": "evidence-1", "sha256": "<sha256 da evidência>"}],
  "tools": [],
  "model": null,
  "limitations": ["Análise dinâmica não executada"]
}
```

analysisStatus: completed | partial | failed. verdict: approved | rejected | review_required | undetermined. check: passed | warning | failed | not_executed | error. Campos sem evidência não devem ser preenchidos com valores inventados. IA deve registrar modelo, versões de prompts, configuração e referências aos trechos relevantes.

O relatório não altera a assinatura de desenvolvedor nem substitui autorização externa do distribuidor definida na ADR 0009 da COVIL Game Spec.

HOM-005 encerra a inspeção e entrega parecer, evidências, limitações e recomendações ao host. review_required indica questão passível de revisão humana; undetermined indica insuficiência operacional ou técnica. Rejeição por suspeita material não esclarecida permanece rejeição. O host registra revisão e decisão em documento separado vinculado ao hash do pacote e do parecer; não modifica o parecer original. Análise dinâmica opcional não executada deve ser declarada e impede aprovação quando obrigatória pela política.

O report.json integra o SDP de resultado; a assinatura fica exclusivamente no signature.json nativo do SDP. O perfil org.covil.inspect é autenticado pelo inventário. O objeto original é referenciado por SHA-256, não duplicado.
