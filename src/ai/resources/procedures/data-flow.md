# data-flow — v1.0
Objetivo: identificar fluxos relevantes entre fontes, transformações, armazenamento e destinos.
Aplicabilidade: obrigatório quando houver código; caso contrário, registrar não aplicável.
Evidências esperadas: referências de arquivo/linha e achados determinísticos pertinentes.
Método: acompanhar dados entre arquivos quando o contexto permitir; distinguir fluxo comprovado de possibilidade.
Limitações: fluxo dinâmico, reflexão e dependências externas podem ocultar etapas.
Insuficiência: arestas entre arquivos omitidos ou destinos não resolvidos ficam inconclusivos.
Saída: contrato `covil.hom004.analysis/1.0`.
