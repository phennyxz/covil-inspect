# HOM-001 — Contrato conceitual de relatório v0.1

O JSON de inspeção será produzido por etapa futura; o exemplo não é resultado real nem documento assinado. O relatório está ligado ao SHA-256 dos bytes exatos do VLG, à política versionada e às evidências. Um pacote alterado exige novo resultado. HOM-006 deverá definir serialização canônica, assinatura com domínio separado, vínculo da chave institucional à CA e rotação/revogação.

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
    "developerSignature": "not_executed",
    "manifestCoherence": "passed",
    "staticAnalysis": "warning",
    "semanticAnalysis": "not_executed",
    "dynamicAnalysis": "not_executed"
  },
  "findings": [
    {
      "id": "finding-1",
      "severity": "high",
      "category": "undeclared_capability",
      "file": "game.js",
      "line": 147,
      "description": "Capacidade não declarada",
      "source": "static_analysis",
      "evidenceRefs": ["evidence-1"]
    }
  ],
  "evidence": [{"id": "evidence-1", "sha256": "<sha256 da evidência>"}],
  "tools": [],
  "model": null,
  "limitations": ["Análise dinâmica não executada"],
  "signature": null
}
```

analysisStatus: completed | partial | failed. verdict: approved | rejected | review_required | undetermined. check: passed | warning | failed | not_executed | error. Campos sem evidência não devem ser preenchidos com valores inventados. IA deve registrar modelo, versões de prompts, configuração e referências aos trechos relevantes.

O relatório não altera a assinatura de desenvolvedor nem substitui autorização externa do distribuidor definida na ADR 0009 da COVIL Game Spec.
