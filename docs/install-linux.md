# Instalação local — Debian, Ubuntu e Xubuntu

## Requisitos

- Linux x86-64 ou arm64 suportado pelas dependências Node locais.
- Node.js >=22.13.0 e npm.
- Checkout confiável do repositório e dependências npm travadas no lockfile.
- Para inspeções completas: ferramentas e bases HOM-003 configuradas conforme [docs/xubuntu.md](xubuntu.md). A interface não as instala.
- Para Vertex: projeto/região/modelo e ADC configurados pelo operador segundo `docs/hom-004.md`. Abrir o app não valida ADC nem gera cobrança.

As ferramentas ClamAV, YARA, OSV-Scanner, Gitleaks, Retire.js, Semgrep e o runtime Node têm licenças e origens próprias. Consulte os artefatos oficiais/gerenciador da distribuição e as notas de dependências antes de instalar. O script existente `scripts/install-dependencies.sh` é planejamento por padrão; só instala com `--apply`, e algumas ferramentas dependem de privilégio administrativo. A interface não chama esse instalador.

## Configuração integrada

Em um checkout confiável, execute `bash scripts/setup-local.sh --plan` para visualizar o plano e `bash scripts/setup-local.sh` para preparar dependências npm, build, seis inspetores, bases e aplicativo. Execute como usuário comum; os instaladores individuais podem solicitar sudo. Não altera fontes APT nem atualiza feeds existentes explicitamente. Se uma etapa de provisionamento falhar, o aplicativo anterior permanece instalado; alterações já feitas nas dependências e bases não são revertidas. ClamAV requer bases FreshClam disponíveis e Semgrep requer Python 3.12 em x86_64. Versões incompatíveis são recusadas pelos instaladores existentes. O diagnóstico final não certifica operação real.

Para instalação assistida interativa, execute `bash scripts/setup-local.sh --assist`. O assistente apresenta o plano, solicita confirmação antes de alterar o sistema e identifica as cinco etapas. Cancelar não instala nada. O modo `--apply` continua disponível para automação. Gemini e CA permanecem opcionais e devem ser configurados nas preferências do aplicativo.

## Preparar e instalar

Em um checkout autenticado e revisado:

```bash
npm ci
npm run lint
npm run typecheck
npm test
npm run build
bash scripts/install-desktop.sh --plan
```

O último comando é somente planejamento. Após revisar os caminhos e a versão Node exibidos:

```bash
bash scripts/install-desktop.sh
```

Instala apenas no usuário atual em `~/.local/opt/covil-inspect`, `~/.local/bin` e `~/.local/share/applications`. Não usa `sudo`, não instala dependências do sistema e não remove scanners. O atalho aparece no menu de aplicativos; a execução abre um servidor efêmero em `127.0.0.1` e mantém o terminal aberto para diagnóstico. O usuário pode também executar `~/.local/bin/covil-inspect desktop --no-open` e abrir o endereço impresso manualmente.

## Atualização

Atualize o checkout por procedimento Git normal, confira o commit e a origem, rode validações e build. Então execute novamente `bash scripts/install-desktop.sh`. A atualização não remove configuração nem dados XDG; não há atualização automática.

## Desinstalação

```bash
bash scripts/uninstall-desktop.sh
```

Digite `REMOVER` quando solicitado. O aplicativo/atalho é removido, mas configuração, histórico, quarentena, evidências e pareceres permanecem. Para pedir também a remoção permanente dos dados locais:

```bash
bash scripts/uninstall-desktop.sh --remove-data
```

Além da confirmação `REMOVER`, é necessária a confirmação `APAGAR-DADOS`. Chaves do Wallet e ferramentas do sistema nunca são removidas.

## Diretórios

- Aplicativo: `~/.local/opt/covil-inspect`.
- Configuração: `${XDG_CONFIG_HOME:-~/.config}/covil-inspect/settings.json` (mode 0600).
- Dados: `${XDG_DATA_HOME:-~/.local/share}/covil-inspect/operator/` (diretórios privados; quarentena, histórico, evidências e SDP).
- Scanner data: configuração preexistente `~/.local/share/covil-inspect/scanner-data.env` (não é criada pelo app).

Os dados podem conter o VLG original e evidências privadas. Faça backup local cifrado e controle acesso ao usuário Linux. Não copie esses diretórios para relatórios públicos.

## Atualização segura

Encadeie build e instalação com && para não instalar após falha de compilação. O instalador isolado ainda não comprova que dist corresponde ao checkout atual. Diagnósticos CA e Vertex estão descritos no [manual](operator-manual.md); não substituem testes operacionais [COV](coverage-evolution.md).

### Instalação e atualização automáticas

Sem flags, `setup-local.sh` e `install-desktop.sh` instalam ou atualizam conforme a presença da instalação ativa. `--plan` é somente leitura; `--apply` permanece como alias de compatibilidade. `--keep-old` conserva a instalação imediatamente anterior em `~/.local/opt/covil-inspect.old` somente se manifesto, lockfile e dependência instalada confirmarem o baseline minimatch 11.0.10. Uma instalação antiga sem esse baseline não é preservada. O histórico e as preferências permanecem nos diretórios XDG existentes. A cópia anterior não recebe launcher separado nem restauração automática. O instalador desktop executa npm ci --ignore-scripts, confere as versões e refaz o build antes de substituir o aplicativo; inclui o lockfile na distribuição. A versão 11.0.10 refere-se à dependência minimatch, não à versão do COVIL Inspect.
