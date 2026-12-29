import type { ApiKey } from '../domain/apiKey';
import type {
	DecisionConclusion,
	DetectedEntitySpan,
	GuardrailAction,
	GuardrailOutcome,
	ReasonSummary,
	RuleResultSummary,
} from '../domain/guardrailOutcome';
import type { GuardrailOperation, RedactionStyle } from '../domain/guardrailRequest';
import { assertNever, type FailurePolicy, type RuleMode } from '../domain/primitives';
import { redactDetectedSpans } from './piiRedactor';
import { scrubSecrets } from './secretScrubber';

export interface DecisionSnapshot {
	readonly id: string;
	readonly conclusion: DecisionConclusion;
	readonly ttl: number;
	readonly reason: ReasonSummary;
	readonly results: readonly RuleResultSummary[];
}

export interface SensitiveInfoCapture {
	readonly allowed: readonly DetectedEntitySpan[];
	readonly denied: readonly DetectedEntitySpan[];
}

export interface SensitiveInfoRedactionContext {
	readonly text: string;
	readonly redact: boolean;
	readonly redactionStyle: RedactionStyle;
	readonly captured?: SensitiveInfoCapture;
}

export interface MapDecisionParams {
	readonly decision: DecisionSnapshot;
	readonly operation: GuardrailOperation;
	readonly mode: RuleMode;
	readonly failurePolicy: FailurePolicy;
	readonly sensitiveInfo?: SensitiveInfoRedactionContext;
	readonly apiKey?: ApiKey;
}

function scrubReason(reason: ReasonSummary, apiKey?: ApiKey): ReasonSummary {
	if (reason.type === 'ERROR') {
		return {
			type: 'ERROR',
			message: scrubSecrets(reason.message, apiKey),
		};
	}
	return reason;
}

function scrubRuleResults(
	results: readonly RuleResultSummary[],
	apiKey?: ApiKey,
): readonly RuleResultSummary[] {
	return results.map((entry) => ({
		...entry,
		reason: scrubReason(entry.reason, apiKey),
	}));
}

function resolveDetectedSpans(
	reason: ReasonSummary,
	captured?: SensitiveInfoCapture,
): SensitiveInfoCapture {
	if (captured !== undefined) {
		return captured;
	}
	if (reason.type === 'SENSITIVE_INFO') {
		return {
			allowed: reason.allowed,
			denied: reason.denied,
		};
	}
	return { allowed: [], denied: [] };
}

export function mapDecisionToOutcome(params: MapDecisionParams): GuardrailOutcome {
	const { decision, operation, mode, failurePolicy, sensitiveInfo, apiKey } = params;
	const scrubbedRuleResults = scrubRuleResults(decision.results, apiKey);
	let effectiveReason = scrubReason(decision.reason, apiKey);

	let redacted: boolean | undefined;
	let redactedText: string | undefined;
	let detectedEntities: readonly DetectedEntitySpan[] | undefined;
	let redactions: GuardrailOutcome['redactions'];

	if (operation === 'sensitiveInfo' && sensitiveInfo !== undefined) {
		const spans = resolveDetectedSpans(effectiveReason, sensitiveInfo.captured);
		detectedEntities = spans.denied;

		if (
			effectiveReason.type === 'NONE' &&
			(spans.denied.length > 0 || spans.allowed.length > 0)
		) {
			effectiveReason = {
				type: 'SENSITIVE_INFO',
				allowed: spans.allowed,
				denied: spans.denied,
			};
		}

		if (sensitiveInfo.redact) {
			const output = redactDetectedSpans(
				sensitiveInfo.text,
				spans.denied,
				sensitiveInfo.redactionStyle,
			);
			redacted = output.redactedCount > 0;
			redactedText = output.redactedText;
			redactions = output.redactions;
		} else {
			redacted = false;
			redactedText = sensitiveInfo.text;
			redactions = [];
		}
	}

	let allowed: boolean;
	let denied: boolean;
	let action: GuardrailAction;
	let errorText: string | undefined;

	switch (decision.conclusion) {
		case 'ALLOW': {
			allowed = true;
			denied = false;
			action = redacted === true ? 'redact' : 'allow';
			break;
		}
		case 'DENY': {
			allowed = false;
			denied = true;
			action = 'deny';
			break;
		}
		case 'CHALLENGE': {
			allowed = false;
			denied = false;
			action = 'challenge';
			break;
		}
		case 'ERROR': {
			errorText =
				effectiveReason.type === 'ERROR'
					? effectiveReason.message
					: 'Arcjet returned an error decision';
			if (failurePolicy === 'failClosed') {
				allowed = false;
				denied = true;
			} else {
				allowed = true;
				denied = false;
			}
			action = 'error';
			break;
		}
		default:
			return assertNever(decision.conclusion);
	}

	return {
		allowed,
		denied,
		conclusion: decision.conclusion,
		action,
		decisionId: decision.id,
		operation,
		mode,
		failurePolicy,
		ttl: decision.ttl,
		reason: effectiveReason,
		ruleResults: scrubbedRuleResults,
		...(redacted !== undefined ? { redacted } : {}),
		...(redactedText !== undefined ? { redactedText } : {}),
		...(detectedEntities !== undefined ? { detectedEntities } : {}),
		...(redactions !== undefined ? { redactions } : {}),
		...(errorText !== undefined ? { error: errorText } : {}),
	};
}
