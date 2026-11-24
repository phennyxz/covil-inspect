# ADR 0001 — Fronteiras de inspeção e confiança

**Status:** proposto para revisão (HOM-001, 2026-11-23).

Decisão: COVIL Inspect inspeciona VLG e produz evidências vinculadas criptograficamente ao conteúdo. Não é a CA, não é o formato SDP/VLG, não é o host e não possui autorização universal para distribuir jogos. Preserva VLG e assinatura do desenvolvedor; a eventual autorização do distribuidor fica em envelope externo, conforme Game Spec ADR 0009.

A política baseline rejeita pacote com ofuscação deliberada, código não inspecionável ou intenções funcionais difusas **comprovadas**. Minificação por si só não é ofuscação. Gemini apenas auxilia e não pode aprovar sozinho; hipóteses sem prova exigem revisão. Falha técnica obrigatória resulta em parecer inconclusivo. Rejeição de pacote não equivale a banimento de desenvolvedor.

Consequência: relatórios com hashes, versões de analisadores e limitações; assinatura institucional futura separada do distribuidor; VLG permanece padrão aberto.

**Decisão aprovada:** revisão humana assistida e homologação pertencem ao distribuidor. Inspect encerra o processamento com parecer automatizado; não espera decisão humana. Ver ADR 0002.
