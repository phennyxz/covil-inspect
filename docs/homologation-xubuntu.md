# Roteiro de homologação operacional — Xubuntu

Este roteiro é preparação, não registro de execução. Marque cada etapa somente após capturar evidências sanitizadas e revisão do operador.

## 1. Instalação limpa

- Registrar versão/arquitetura do Xubuntu, Node e commit da release.
- Conferir dependências/licenças das ferramentas e consultar `bash scripts/install-dependencies.sh <tool>` em modo plano.
- Com autorização do operador, instalar/configurar as ferramentas e bases individualmente; nunca atualizar bases dentro do teste.
- Rodar `npm ci`, lint, typecheck, testes e build; executar `bash scripts/install-desktop.sh --plan` como plano e então `bash scripts/install-desktop.sh` para aplicar.
- Confirmar bind em `127.0.0.1`, CSP, CSRF, permissões XDG e ausência de escuta pública.

## 2. Diagnóstico e configuração

- Executar `~/.local/bin/covil-inspect diagnose` e salvar relatório local sanitizado.
- Confirmar individualmente versão, configuração/base e limitação de ClamAV, YARA, OSV-Scanner, Gitleaks, Retire.js, Semgrep CE, AST e texto. Não tratar instalados como operacionalmente aprovados sem controle real.
- Configurar CA/ADC/modelo sem imprimir tokens. Testar conexão CA somente quando autorizado.
- Confirmar modelo Gemini e teto HOM-004; negar a autorização remota e comprovar ausência de chamadas. Quando houver autorização de gestão, iniciar `COVIL_HOM004_REMOTE_PROCESSING_AUTHORIZED=1 covil-inspect desktop`; o consentimento adicional por inspeção continua obrigatório.

## 3. Inspeção integrada

- Usar fixture sintética CTRL-009 assinada com chave de teste.
- Verificar HOM-002: hash, assinatura de teste, inventário, quarentena e preservação dos bytes.
- Executar oito ferramentas reais sem atualizar suas bases; registrar estado, versão, cobertura, achados e limitações individualmente.
- Confirmar Gitleaks/barreira de privacidade e que credencial sintética/fragmentos não aparecem no payload, logs públicos ou artefatos.
- Antes do Gemini, revisar payload e estimativa, registrar autorização de processamento remoto e custo máximo. A chamada faturável exige autorização específica de gestão, além do consentimento operacional.
- Executar uma única inspeção; comparar HOM-004 estrutural/referencialmente e semanticamente, HOM-005 e limitações. Não inferir aprovação de ausência de alertas.

## 4. Emissão e verificação

- Configurar somente chave pública/identidade esperada e validar estado da chave CA. Registrar autoridade Inspect como não verificável no CA atual.
- Preparar pacote SDP, assinar no app Wallet com chave de teste autorizada, importar e finalizar no Inspect. Não exportar chave privada.
- Testar assinatura, inventário, manifesto, hash do parecer e do VLG; executar verificação independente offline e online. A execução prévia da função Python do Wallet não substitui teste do aplicativo desktop.
- Guardar evidência do fluxo completo, sem incluir segredos, VLG ou evidências privadas em relatório compartilhado.

## 5. Resiliência e operação

- Interromper processo em recebimento e processamento; conferir quarentena e estado `interrupted`, sem conversão em conclusão.
- Reabrir histórico sem repetir scans/IA; testar falhas de persistência, indisponibilidade CA e ferramenta.
- Testar atualização da instalação sem apagar dados e desinstalação com dados preservados. Testar remoção de dados apenas em perfil descartável com confirmação.
- Medir CPU, RAM, espaço, duração e compatibilidade visual sob Xubuntu real.

## Critério de conclusão

Registrar todas as etapas como executadas/não executadas, evidências e limitações. Vertex real depende de autorização paga; Wallet desktop e consulta CA dependem de operadores/contas; instalação e UI dependem de Xubuntu. Não declarar HOM-007 homologada até revisão do conjunto e aceite da gestão. Mesmo concluída, a cadeia atual não possui cobertura suficiente para aprovação automática.
