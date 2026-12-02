# ADR-0002: Processamento remoto do código VLG na HOM-004

- Estado: aprovado pela gestão
- Data: 2026-12-02
- Escopo: HOM-004, exclusivamente o perfil VLG validado
- Substitui parcialmente: ADR-0001 somente quanto ao gate de cobertura Gitleaks para conteúdo VLG

## Contexto

O VLG é destinado a distribuição e execução em navegadores; seu código-fonte é disponibilizado a clientes após aprovação/publicação. A HOM-004 utiliza um provedor remoto contratado para análise contextual. A cobertura desconhecida do Gitleaks continua relevante para a avaliação, mas impedir qualquer análise de código por essa incerteza suprime a função contextual do inspetor.

## Decisão

Código e metadados pertencentes a um VLG validado pela HOM-002 podem ser processados remotamente somente após autorização explícita do operador (`COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED=1`). A configuração é externa ao pacote e não é persistida em arquivo versionado.

Achados Gitleaks e padrões reconhecidos de segredo são mascarados antes da transmissão, mantendo código não afetado e contexto funcional ao redor. O Gitleaks continua obrigatório; estado, achados, cobertura e limitações permanecem registrados. Cobertura incompleta/desconhecida não impede sozinha o processamento contextual, não é promovida a completa e permanece risco residual para qualquer decisão posterior.

O Inspect não transmite dados do host, credenciais operacionais, identidade obtida da COVIL CA nem chaves privadas institucionais. O pacote original e as evidências privadas não são modificados. O resultado registra arquivos e conteúdos incluídos, mascarados, omitidos ou truncados; truncamento silencioso continua proibido. O consentimento para processamento não é aprovação do pacote nem autorização de distribuição.

Esta decisão não se aplica a outros perfis SDP, softwares corporativos, informação classificada ou futuras aplicações sem revisão própria. Para esses perfis permanece vigente o gate anteriormente documentado.

## Consequências

- O montador de contexto e as operações complementares devem compartilhar as mesmas regras de autorização e sanitização.
- A cobertura desconhecida do Gitleaks deve permanecer visível e pode impedir suficiência posterior.
- Segredos não detectados continuam risco residual; nenhuma garantia de detecção universal é feita.
- A bateria e os critérios cognitivos não são alterados por esta decisão.
