# Inspector contract

Inspectors return versioned evidence, findings, coverage and status (completed, partial, failed, skipped). The policy engine alone decides verdicts. Mandatory incomplete checks prevent approval. Registry entries declare required inputs, external destinations, timeout, cost and version. Cache keys include package hash, policy and inspector versions, configuration and evidence freshness. Stop early only on conclusive rejection, recording skipped checks.

VirusTotal: hash-only by default, subject to commercial API terms; unknown hash is not clean. No file upload without explicit authorization and approved private handling. ClamAV, YARA, Semgrep, OSV and Gitleaks are local-first candidates; Gemini is a separate semantic adapter with restricted disclosure. No inspector may publish packages or execute package code outside a dedicated sandbox.
