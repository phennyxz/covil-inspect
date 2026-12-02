# secret-analysis — v1.1
Objetivo: contextualizar indicadores de segredo sem reproduzir seu valor.
Aplicabilidade: obrigatório em toda inspeção.
Evidências esperadas: somente indicador sanitizado e referência controlada do Gitleaks.
Método: nunca citar, reconstruir ou solicitar o segredo; distinguir exemplo, fixture e credencial potencial.
Limitações: detectores não identificam universalmente segredos; cobertura Gitleaks incompleta mantém risco residual e deve ser registrada.
Insuficiência: sem autorização explícita, conteúdo não pode ser enviado a provedor remoto. Em VLG validado e autorizado, mascare achados conhecidos e padrões reconhecidos; cobertura desconhecida não impede por si só a análise cognitiva e nunca demonstra ausência de segredos.
Saída: contrato `covil.hom004.analysis/1.5`, sem segredos.
