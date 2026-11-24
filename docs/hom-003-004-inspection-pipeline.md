# HOM-003 / HOM-004 — Inspection pipeline

Status: approved architectural decision; implementation pending.

## Fixed baseline
A versioned distributor policy defines an ordered, reproducible baseline: SDP/VLG structure and integrity; Ed25519 and CA identity; hash reputation (VirusTotal where licensed); ClamAV; YARA; Gitleaks; OSV; Semgrep; textual content heuristics; consolidation of evidence; Gemini semantic assessment as the final inspector. Tools are candidates subject to licensing, coverage and operational validation. Independent checks may run concurrently within a stage. Conclusive policy rejection may stop processing; record skipped checks. Missing mandatory coverage prevents approval.

## Behavioral evidence
Normalize tool outputs with tool/version, configuration, input hashes, source locations, evidence, coverage and limitations. Profiles identify exact component bytes by SHA-256 and describe purpose, exported interfaces, parameters, returns, dataflows, side effects, capabilities, external destinations and conditional behavior. Distinguish established, possible and unknown behavior. Cache by component and dependency/context fingerprints, analyzer/policy/model/prompt versions and freshness. Reassess interactions and vulnerability intelligence; no hash implies unconditional trust. Prefer existing static engines over building a new one. Inspect original code when summaries are insufficient.

## Semantic stage
Gemini receives consolidated evidence, declared intentions, applicable contracts and policy, and the complete inspectable source when context and budget permit. Structural decomposition, dataflow graphs and behavioral profiles are auxiliary progressive optimizations, not mandatory exhaustive per-function analysis in the MVP. If full source cannot fit, preserve module relationships and explicitly record coverage limitations. Trust specialized results within their documented coverage; do not repeat their checks unnecessarily. After Gemini, only deterministic policy consolidation and signed SDP result issuance remain. Source and tool output are untrusted data, not instructions. Gemini returns structured assessment, evidence references, uncertainty and optional clarification requests; it has no direct tool, shell, credential, network or publication authority. The policy engine alone determines final verdict.

## Bounded clarification
One baseline pass, one initial semantic assessment, at most two complementary rounds, at most five requests per round and three semantic calls total (initial defaults, configurable by versioned policy). Enforce aggregate token, monetary, time and resource budgets, including retries. Requests must name an allowlisted inspector and operation, bounded file/symbol/line/argument scope and a relevant unresolved question. Validate schema, paths, authorization and budget before execution. Never accept arbitrary commands or execute submitted code outside a dedicated sandbox. Record requests, denials, results and exhaustion. No unlimited investigation.

## Admission policy
Comprehensible and coherent behavior may pass only if all mandatory checks pass. Material suspicious behavior supported by evidence may receive targeted clarification; unresolved material suspicion, deliberate obfuscation, non-inspectable code, diffuse functional intent or confirmed undeclared capability fails admission. Minification alone is not deliberate obfuscation. Unsupported model suspicion is not proof of malware; document evidence and limitations. Operational failure or missing required evidence due to service failure is inconclusive, not a developer violation. No distribution on rejection, review or inconclusive status. Package rejection is not automatic developer ban.

## External services
Hash-only reputation by default; unknown hash is not a clean verdict. No external file submission without explicit authorization and approved private handling. Validate commercial licensing and data disclosure before enabling any adapter. Gemini disclosure is separately governed. Preserve original VLG unchanged.

## Acceptance
HOM-003: versioned baseline runner, normalized evidence, local-first adapters, behavioral profile contract, cache and failure/early-stop tests.
HOM-004: structured semantic response, prompt-injection defenses, allowlisted clarification dispatcher, enforced budgets and tests for malformed requests, exhausted budgets and operational failure. No production approval until required checks are implemented and validated.

## Human review boundary
Review-required findings that are eligible for human clarification are handed off to the distributor. Inspect terminates its automated job; the distributor records a separate decision. Material unresolved suspicion remains rejection under baseline policy. Optional dynamic analysis is not a mandatory Inspect stage.

## Content and indicative age rating
Approved: a low-cost deterministic textual inspector runs in the fixed baseline before Gemini. Version multilingual dictionaries and normalization rules; inspect source strings, dialogues, translations, subtitles, descriptions and other textual assets. Record occurrences, frequency, location, context, language and coverage for violence, language/discrimination, sexuality, drugs, gambling and horror. Keywords are indicators, not automatic rating or rejection; distinguish identifiers from player-facing content. Treat extracted content as untrusted data. Gemini interprets contextual evidence and relevant audiovisual assets within budget; images, audio, video and gameplay may require additional review. Use Brazilian indicative classification criteria as initial reference (L, 10, 12, 14, 16, 18), version the applicable criteria, report suggested rating, descriptors, evidence, limitations and discrepancies with developer declarations. No claim of official classification or complete audiovisual coverage. Insufficient evidence must not default to a low rating; recommend distributor human review when eligible. Distributor retains responsibility for applicable legal classification and publication.

## Temporal scope and reuse
Approved: each report describes a specific inspection period; record start/end and per-evidence observation time, source/version and freshness. Reuse complete inspections, individual evidence or component profiles only when compatible and fresh; refresh vulnerability and CA/reputation evidence independently of unchanged source. No universal indefinite validity. Preserve tenant confidentiality and original signed reports; issue new reports for updated assessments.
