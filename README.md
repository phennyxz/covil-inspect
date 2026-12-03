# COVIL Inspect

Software desktop independente de inspeção automatizada de jogos COVIL. Recebe VLG e devolve laudo SDP assinado ao remetente. Não compila, publica, homologa ou autoriza distribuição. Jogai e outros distribuidores tomam suas próprias decisões.

Estado: HOM-002 aprovada para execução local. HOM-003 foi aprovada operacionalmente pela gestão após rodada real no Xubuntu com 14/14 controles aprovados (evidência em [docs/hom-003.md](docs/hom-003.md)). HOM-004 possui implementação local em revisão; uma integração real com Vertex foi executada, mas falhou com `MAX_TOKENS` no limite de saída de 1.536, e o Gitleaks não comprovou cobertura por arquivo. A próxima rodada integrada, com saída máxima de 8.192 tokens, está preparada e aguarda autorização. HOM-005 em diante permanecem pendentes.

[Arquitetura](docs/architecture.md) · [Inspeção](docs/inspection.md) · [Política](docs/policy.md) · [Laudo](docs/report.md) · [API futura](docs/api.md) · [Segurança](docs/security.md) · [Implementação](docs/implementation.md)

## Contratos de implementação

- [HOM-002](docs/hom-002.md)
- [HOM-003](docs/hom-003.md)
- [HOM-004](docs/hom-004.md)
- [HOM-005](docs/hom-005.md)
- [HOM-006](docs/hom-006.md)
- [HOM-007](docs/hom-007.md)

V1 Linux, inicialmente CLI. [Operação online futura](docs/online-operation.md).

[Dependências locais no Xubuntu (preliminar)](docs/xubuntu.md).
