import { sha256Hex, HOM004_POLICY_VERSION, HOM004_PROMPT_VERSION } from './contracts.js';
import { loadInstitutionalInstructions } from './procedures.js';

export const INSTITUTIONAL_INSTRUCTIONS = loadInstitutionalInstructions().content;

export const HOM004_POLICY_TEXT = `Policy: Rejecting evidence must be deterministic and independently established; this AI does not reject. Confirmed undeclared COVIL capability use, deliberate obfuscation, or code demonstrably not inspectable may be policy evidence for HOM-005. Unconfirmed suspicion, tool failure, or insufficient coverage is not a proven violation. Minification alone is not obfuscation. Do not approve when mandatory coverage is incomplete. Classification descriptors: violence, language, discrimination, sexuality, drugs, gambling, horror, other. A suggested rating is non-official.`;

export const PROMPT_SHA256 = sha256Hex(`${HOM004_PROMPT_VERSION}\n${INSTITUTIONAL_INSTRUCTIONS}\n${HOM004_POLICY_VERSION}\n${HOM004_POLICY_TEXT}`);
