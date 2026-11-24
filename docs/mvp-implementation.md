# MVP implementation gates

Approved architecture: VLG in, signed SDP out; submitter does not select tools. API and isolated worker on Cloud Run, minimum instances zero, sequential local CLI execution. No package code execution. Gemini via Vertex AI is the final inspector and may request at most three additional individual allowlisted analyses. VirusTotal disabled initially. No GitHub integration or publication.

1. HOM-002: pin upstream SDP/VLG and CA contracts; implement strict bounded ZIP parsing, inventory and profile validation, signature schema mapping and CA adapter; adversarial fixtures and tests.
2. HOM-003: install/version local tools and compatible rules, normalize evidence, test failures and early rejection. Measure memory, runtime and database refresh costs.
3. HOM-004: Gemini structured output, prompt injection defenses, bounded dispatcher and aggregate budgets.
4. HOM-005/006: deterministic verdict, temporal and classification evidence, native signed SDP output; verify institutional CA identity and KMS Ed25519 compatibility.
5. HOM-007: authenticated API, atomic free quota, idempotency, private storage and tenant isolation, queue and deployment tests.

Open implementation parameters (not new product requirements): weekly window and retry accounting, retention, measured CPU/RAM/time/token limits, exact tool/rule versions and licensing, CA endpoint configuration. Do not claim production readiness before tests. No paid tier in MVP.
