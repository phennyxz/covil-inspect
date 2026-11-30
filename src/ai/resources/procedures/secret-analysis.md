# secret-analysis — v1.0
Objetivo: contextualizar indicadores de segredo sem reproduzir seu valor.
Aplicabilidade: obrigatório em toda inspeção.
Evidências esperadas: somente indicador sanitizado e referência controlada do Gitleaks.
Método: nunca citar, reconstruir ou solicitar o segredo; distinguir exemplo, fixture e credencial potencial.
Limitações: detectores não identificam universalmente segredos; scanner incompleto bloqueia transmissão remota de conteúdo bruto.
Insuficiência: cobertura Gitleaks ausente/incompleta exige limitar o contexto e registrar a lacuna.
Saída: contrato `covil.hom004.analysis/1.0`, sem segredos.
