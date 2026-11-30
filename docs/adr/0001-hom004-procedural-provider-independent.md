# ADR-0001 — HOM-004 procedural e independente de provedor

- Estado: aprovado pela gestão (PR #15, comentário 7281416170); implementação local em revisão.
- Data do registro: 2026-11-30.

## Decisão

A HOM-004 seguirá procedimentos institucionais versionados, selecionados por regras determinísticas, independentemente do fornecedor de IA. Vertex AI/Gemini é o provedor principal. Ollama local é o provedor de contingência, condicionado à homologação cognitiva do modelo e da configuração exatos. Modelos não homologados são experimentais e não satisfazem requisitos institucionais.

As instruções da IA são artefatos próprios, separados do AGENTS.md de desenvolvimento, carregados explicitamente pelo orquestrador. Procedimentos fornecem método e critérios, sem antecipar conclusões. Conteúdo do VLG permanece dado não confiável.

O limite de três análises complementares, os orçamentos, os resultados determinísticos e os critérios institucionais são globais à inspeção e não reiniciam na contingência. Falhas do provedor primário são mantidas no histórico da rodada. HOM-004 não emite veredito nem determina suficiência; esses dados ficam para HOM-005.

## Consequências

- Versão e SHA-256 de instruções e procedimentos são registrados no contexto e resultado.
- A seleção de procedimentos depende de inventário, capacidades, resultados e cobertura disponíveis.
- Conteúdo pode ser dividido por seleção integral de arquivos e recuperação complementar limitada; qualquer omissão ou incapacidade de relacionar arquivos mantém cobertura parcial.
- A indisponibilidade/incompletude do Gitleaks bloqueia o envio remoto de texto livre, valores e caminhos do pacote. Isso reduz contexto e pode tornar a análise parcial.
- A API do Ollama é local, não instala nem baixa modelos, e os modelos atualmente considerados não estão homologados.
- Nenhuma chamada Vertex, instalação, download de modelo ou provisionamento é feita automaticamente.
