# COVIL Inspect

Independent security, transparency and compliance inspection for SDP-backed COVIL VLG game packages.

**Status: HOM-002 — initial ingestion and authentication implementation. No operational inspection service or approval authority yet.**

The project will validate package integrity and VLG contracts, analyze source code with deterministic checks and Vertex AI/Gemini, and produce evidence-backed reports bound to the SHA-256 of the exact package bytes. Inspection findings do not independently authorize distribution. The developer-signed VLG is preserved, and any distributor authorization remains a separate external envelope under COVIL Game Spec ADR 0009.

Baseline policy: confirmed intentional obfuscation, uninspectable code, undeclared capabilities or diffuse/incoherent functional intent lead to package rejection. Minification alone is not necessarily obfuscation. Gemini has no publishing or final-approval authority. Rejected packages do not automatically ban developer accounts.

See the canonical contracts: [SDP](https://github.com/phennyxz/SDP-Self-Declared-Digital-Package-Standard), [COVIL Game Spec](https://github.com/phennyxz/covil-game-spec), [COVIL CA](https://github.com/phennyxz/covil_ca).

Human-assisted review and distribution authorization belong to the distributor. Inspect issues automated evidence-backed opinions; dynamic automated inspection is an optional future extension.

## MVP baseline
SDP/VLG validation; Ed25519 and COVIL CA; ClamAV; YARA; OSV-Scanner; Gitleaks; Retire.js; Semgrep CE with compatible rules; AST and COVIL capability checks; textual content heuristics; evidence consolidation; Gemini as final inspector. VirusTotal is optional and disabled until commercially licensed.

Input: VLG. Output: signed SDP returned to the submitter. No GitHub integration, build or publishing. Two scale-to-zero Cloud Run services (API and worker); local CLI tools share the worker container. See [pipeline](docs/hom-003-004-inspection-pipeline.md) and [implementation plan](docs/mvp-implementation.md).
