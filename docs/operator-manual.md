# Manual offline do operador

## Início

Abra COVIL Inspect pelo menu ou rode `covil-inspect desktop`. O serviço é local, acessível somente em loopback e termina ao fechar o processo/terminal. `covil-inspect diagnose` executa somente diagnóstico local. Não instala ferramentas, não executa inspeções, não consulta CA e não chama Vertex.

## Diagnóstico e configuração

Use Diagnóstico do ambiente para verificar disponibilidade/versões reportadas dos oito inspetores e limitações. Uma ferramenta instalada não significa que esteja operacional ou possua base completa. Configure suas bases offline pelos procedimentos já aprovados; a tela não atualiza bases.

Em Configurações, o operador pode informar projeto, região, modelo Gemini, limites já aceitos no HOM-004, URL HTTPS da CA e chaves públicas para emissão/verificação offline. Nunca insira chave privada ou senha do Wallet. ADC é configurada fora do Inspect por fluxo oficial e não é exibida. O diagnóstico apenas verifica a presença do arquivo ADC, não autentica nem envia requisição.

Habilite processamento remoto nas preferências e confirme separadamente cada inspeção. A variável `COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED=1` permite o gate; qualquer outro valor explícito o bloqueia. Sem a variável, vale a preferência local (desabilitada por padrão). O pacote não concede autorização.

## Nova inspeção

Selecione um VLG local. A tela mostra nome e tamanho; selecionar não executa seu conteúdo. Escolha explicitamente processamento remoto se deseja enviar conteúdo sanitizado autorizado ao Vertex. A confirmação é específica daquela inspeção e pode gerar custo. Sem autorização, HOM-002/HOM-003/HOM-005 ainda podem produzir resultado parcial; HOM-004 não transmitirá conteúdo remoto.

O pipeline aplica limites e validações HOM-002 e executa os inspetores existentes. Acompanhe eventos, falhas, duração e limitações. Cancelamento fica disponível durante HOM-003/HOM-004, sujeito ao tempo de resposta dos subprocessos; ingestão ainda não oferece cancelamento imediato. Uma interrupção é registrada como `interrupted`, nunca concluída.

## Resultados e vereditos

O histórico preserva estados operacionais separadamente de `approved`, `rejected`, `review_required` e `undetermined`. `undetermined` não é aprovação. Ausência de achados não prova segurança. A V1 não possui cobertura suficiente para aprovação automática na cadeia real. Subsídios cognitivos, referências candidatas e evidências privadas permanecem distinguidos; validade de referência não prova pertinência semântica.

Use Exportar parecer JSON para compartilhar apenas o parecer HOM-005 sanitizado. Evidências privadas requerem ação explícita individual. Arquivos baixados não são executados. A classificação indicativa, quando presente, é contextual e não oficial.

## Assinatura externa pelo Wallet

Configure o ID e a chave pública do emissor, prepare o pacote não assinado, baixe-o e abra-o manualmente no COVIL Wallet. Autorize a operação dentro do Wallet e importe aqui o pacote assinado. Inspect verifica que arquivos protegidos não mudaram, valida assinatura, integridade e vínculo com o VLG em quarentena. Nunca exporte chave privada nem compartilhe a senha Wallet. Este fluxo assistido não representa integração operacional homologada com o aplicativo Wallet. O CA atual não oferece autoridade/papel próprio de emissor Inspect.

## Verificação independente

Selecione um pacote SDP assinado. Uma chave pública confiável precisa ser configurada explicitamente para verificação offline; a chave embutida no pacote não estabelece confiança por si. Se CA estiver configurada, a verificação pode consultar identidade e estado atual. Opcionalmente forneça o VLG original para conferir o hash. Integridade válida e assinatura válida não significam jogo seguro, política reconhecida, autoridade institucional ou veredito aprovado.

## Custos, privacidade e retenção

Somente processamento Gemini pode gerar cobrança; consentimento remoto é explícito por inspeção e o orçamento HOM-004 continua aplicado. Diagnóstico não faz chamada paga. VLG, histórico e evidências são locais e privados. Segredos detectados são sanitizados nos fluxos HOM existentes, mas a detecção não é universal. Proteja o perfil Linux e mantenha backups seguros.

Não há expurgo automático nesta V1. Antes de remover dados, preserve arquivos exigidos para auditoria/proveniência. `scripts/uninstall-desktop.sh` mantém dados por padrão; a opção de remoção exige confirmação adicional.

## Falhas e recuperação

Após encerramento inesperado, operações em recebimento ou execução reaparecem como `interrupted`; inspecione etapas e não as trate como concluídas. Reabrir histórico não repete Gemini nem scanners. Corrigir configuração e iniciar nova inspeção cria novo registro. Pareceres SDP emitidos são imutáveis; emita outro pacote em execução própria se necessário.

## Atualização e suporte operacional

Use [instalação Linux](install-linux.md) para atualização/desinstalação e [roteiro Xubuntu](homologation-xubuntu.md) para homologação. A implementação não é declaração de homologação: execução real dos oito binários, Vertex faturável, Wallet desktop e CA dependem de preparação, autorização e ação humana.

## Diagnósticos específicos

`covil-inspect ca-check KEY [SUBJECT] [--format auto|pem|hex|base64url|fingerprint|key-id]` consulta a CA configurada. Hexadecimal de 64 caracteres exige formato explícito no modo de consulta. `covil-inspect vertex-check` realiza contagem sintética de tokens, sem geração ou envio de pacote. Nenhum dos comandos certifica uma inspeção completa. A CLI de submissão ainda não está implementada. Ver [evolução de cobertura](coverage-evolution.md).
