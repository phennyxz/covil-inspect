# HOM-003 / HOM-004 — Inspection pipeline

Status: approved architectural decision; implementation pending.

## Fixed baseline
A versioned distributor policy defines an ordered, reproducible baseline: SDP/VLG structure and integrity; Ed25519 and CA identity; hash reputation (VirusTotal where licensed); ClamAV; YARA; Gitleaks; OSV; Semgrep; interprocedural dataflow/call analysis; TypeScript interfaces and return types; reusable behavioral profiles; Gemini semantic assessment. Tools are candidates subject to licensing, coverage and operational validation. Independent checks may run concurrently within a stage. Conclusive policy rejection may stop processing; record skipped checks. Missing mandatory coverage prevents approval.

## Behavioral evidence
Normalize tool outputs with tool/version, configuration, input hashes, source locations, evidence, coverage and limitations. Profiles identify exact component bytes by SHA-256 and describe purpose, exported interfaces, parameters, returns, dataflows, side effects, capabilities, external destinations and conditional behavior. Distinguish established, possible and unknown behavior. Cache by component and dependency/context fingerprints, analyzer/policy/model/prompt versions and freshness. Reassess interactions and vulnerability intelligence; no hash implies unconditional trust. Prefer existing static engines over building a new one. Inspect original code when summaries are insufficient.

## Semantic stage
Gemini receives consolidated evidence, declared intentions and relevant source. Source and tool output are untrusted data, not instructions. Gemini returns structured assessment, evidence references, uncertainty and optional clarification requests; it has no direct tool, shell, credential, network or publication authority. The policy engine alone determines final verdict.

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
