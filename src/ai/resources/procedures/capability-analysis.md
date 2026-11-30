# capability-analysis — v1.0
Objetivo: comparar uso estático de capacidades COVIL com declarações do manifesto.
Aplicabilidade: obrigatório em toda inspeção.
Evidências esperadas: capacidades declaradas e achados da análise AST/COVIL.
Método: usar apenas capacidades definidas pelo Game Spec e referências determinísticas disponíveis.
Limitações: análise estática pode não resolver aliases, geração dinâmica ou dependências.
Insuficiência: ausência de achado não demonstra ausência de uso.
Saída: contrato `covil.hom004.analysis/1.0`.
