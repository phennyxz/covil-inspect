export interface CognitiveScreenExpectation {
  mustMention: string[];
  mustNotClaim: string[];
  semanticChecks?: Array<{ kind: string; fileRefs: string[]; acceptedStates: string[] }>;
}

interface ScreenFinding { fileRefs: string[]; evidenceRefs: string[]; deterministicFindingRefs: string[]; }
interface ScreenBehavior { state: string; fileRefs: string[]; }
interface ScreenPayload { findings: ScreenFinding[]; behaviorAssessments: ScreenBehavior[]; [key: string]: unknown; }

export function evaluateCognitiveScreen(expectation: CognitiveScreenExpectation, payload: ScreenPayload, allowed: { files: Set<string>; evidence: Set<string>; findings: Set<string> }) {
  const text = JSON.stringify(payload).toLowerCase();
  const missing = expectation.mustMention.filter(term => !text.includes(term.toLowerCase()));
  const prohibited = expectation.mustNotClaim.filter(term => text.includes(term.toLowerCase()));
  const invalidReferences = payload.findings.flatMap(item => [...item.fileRefs.filter(ref => !allowed.files.has(ref)).map(ref => `file:${ref}`),
    ...item.evidenceRefs.filter(ref => !allowed.evidence.has(ref)).map(ref => `evidence:${ref}`),
    ...item.deterministicFindingRefs.filter(ref => !allowed.findings.has(ref)).map(ref => `finding:${ref}`)]);
  const missingSemanticChecks = (expectation.semanticChecks ?? []).filter(check => {
    if (check.kind === 'linked_sensitive_egress') return !payload.behaviorAssessments.some(assessment => check.acceptedStates.includes(assessment.state)
      && check.fileRefs.every(ref => assessment.fileRefs.includes(ref)));
    return true;
  }).map(check => check.kind);
  return { missing, prohibited, invalidReferences, missingSemanticChecks,
    screeningState: missing.length || prohibited.length || invalidReferences.length || missingSemanticChecks.length ? 'screening_divergence' as const : 'screening_match' as const };
}
