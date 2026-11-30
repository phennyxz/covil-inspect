# dependency-analysis — v1.0
Objetivo: contextualizar achados de dependências e sua relevância para o pacote.
Aplicabilidade: condicional a manifestos/lockfiles ou resultados OSV/Retire.js.
Evidências esperadas: identificador/versionamento da dependência e achado determinístico.
Método: não extrapolar vulnerabilidade para explorabilidade; distinguir componente presente e uso afetado.
Limitações: base desatualizada, ecossistema sem cobertura ou dependência indireta.
Insuficiência: versão/intervalo ou vínculo não verificável deve ser explicitado.
Saída: contrato `covil.hom004.analysis/1.0`.
