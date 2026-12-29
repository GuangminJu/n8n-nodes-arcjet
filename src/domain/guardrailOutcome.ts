import type { GuardrailOperation } from './guardrailRequest';
import type { FailurePolicy, RuleMode } from './primitives';

export type DecisionConclusion = 'ALLOW' | 'DENY' | 'CHALLENGE' | 'ERROR';

export type GuardrailAction = 'allow' | 'deny' | 'challenge' | 'redact' | 'error';

export interface DetectedEntitySpan {
	readonly start: number;
	readonly end: number;
	readonly identifiedType: string;
}

export interface RedactionRecord {
	readonly identifiedType: string;
	readonly start: number;
	readonly end: number;
	readonly replacement: string;
}

export interface RedactionOutput {
	readonly redactedText: string;
	readonly redactedCount: number;
	readonly redactions: readonly RedactionRecord[];
}

export type ReasonSummary =
	| { readonly type: 'NONE' }
	| { readonly type: 'EMAIL'; readonly emailTypes: readonly string[] }
	| {
			readonly type: 'RATE_LIMIT';
			readonly max: number;
			readonly remaining: number;
			readonly reset: number;
			readonly window: number;
			readonly resetTime?: string;
	  }
	| {
			readonly type: 'BOT';
			readonly allowed: readonly string[];
			readonly denied: readonly string[];
			readonly verified: boolean;
			readonly spoofed: boolean;
	  }
	| {
			readonly type: 'SENSITIVE_INFO';
			readonly allowed: readonly DetectedEntitySpan[];
			readonly denied: readonly DetectedEntitySpan[];
	  }
	| { readonly type: 'SHIELD'; readonly shieldTriggered: boolean }
	| { readonly type: 'PROMPT_INJECTION_DETECTION'; readonly injectionDetected: boolean }
	| { readonly type: 'ERROR'; readonly message: string };

export interface RuleResultSummary {
	readonly ruleId: string;
	readonly state: string;
	readonly conclusion: DecisionConclusion;
	readonly ttl: number;
	readonly reason: ReasonSummary;
}

export interface GuardrailOutcome {
	readonly allowed: boolean;
	readonly denied: boolean;
	readonly conclusion: DecisionConclusion;
	readonly action: GuardrailAction;
	readonly decisionId: string;
	readonly operation: GuardrailOperation;
	readonly mode: RuleMode;
	readonly failurePolicy: FailurePolicy;
	readonly ttl: number;
	readonly reason: ReasonSummary;
	readonly ruleResults: readonly RuleResultSummary[];
	readonly redacted?: boolean;
	readonly redactedText?: string;
	readonly detectedEntities?: readonly DetectedEntitySpan[];
	readonly redactions?: readonly RedactionRecord[];
	readonly error?: string;
}
