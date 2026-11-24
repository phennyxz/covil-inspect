# Inspector contract

Inspectors return versioned evidence, findings, coverage and status (completed, partial, failed, skipped). The policy engine alone decides verdicts. Mandatory incomplete checks prevent approval. Registry entries declare required inputs, external destinations, timeout, cost and version. Cache keys include package hash, policy and inspector versions, configuration and evidence freshness. Stop early only on conclusive rejection, recording skipped checks.

Fixed MVP baseline: SDP/VLG validation; Ed25519 and COVIL CA; ClamAV; YARA; OSV-Scanner; Gitleaks; Retire.js; Semgrep CE with compatible rules; AST and COVIL capability checks; textual content heuristics; evidence consolidation; Gemini as final inspector. VirusTotal is optional and disabled until commercially licensed.

Third-party disclosure follows ADR 0005; hash-only lookup is an optimization, not a requirement. No package execution, publication, arbitrary shell or model credentials. Gemini alone may request up to three additional individual allowlisted analyses; the orchestrator validates and executes them. The submitter cannot choose tools.
