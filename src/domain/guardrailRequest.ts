import type { ApiKey } from './apiKey';
import type {
	ClientIp,
	DecideUrl,
	DurationSpec,
	FailurePolicy,
	HttpVersion,
	OnDenyAction,
	PositiveInt,
	RuleMode,
	TimeoutMs,
} from './primitives';

export const EMAIL_RULE_TYPES = [
	'DISPOSABLE',
	'FREE',
	'NO_MX_RECORDS',
	'NO_GRAVATAR',
	'INVALID',
] as const;

export type EmailRuleType = (typeof EMAIL_RULE_TYPES)[number];

export const BUILTIN_SENSITIVE_INFO_ENTITIES = [
	'EMAIL',
	'PHONE_NUMBER',
	'IP_ADDRESS',
	'CREDIT_CARD_NUMBER',
] as const;

export type BuiltinSensitiveInfoEntity = (typeof BUILTIN_SENSITIVE_INFO_ENTITIES)[number];

export type RuleListPolicy = 'deny' | 'allow';

export type RedactionStyle = 'typedPlaceholder' | 'genericPlaceholder' | 'mask';

export type GuardrailOperation =
	| 'validateEmail'
	| 'rateLimit'
	| 'detectBot'
	| 'sensitiveInfo'
	| 'shield'
	| 'detectPromptInjection';

export interface ArcjetConfig {
	readonly apiKey: ApiKey;
	readonly baseUrl: DecideUrl;
	readonly timeoutMs: TimeoutMs;
	readonly httpVersion: HttpVersion;
}

export interface RequestContext {
	readonly clientIp: ClientIp;
	readonly method: string;
	readonly host: string;
	readonly path: string;
	readonly userAgent: string;
	readonly headers: Readonly<Record<string, string>>;
}

export interface GuardrailExecutionOptions {
	readonly failurePolicy: FailurePolicy;
	readonly onDeny: OnDenyAction;
	readonly includeInputData: boolean;
}

export interface EmailValidationRequest {
	readonly operation: 'validateEmail';
	readonly mode: RuleMode;
	readonly policy: RuleListPolicy;
	readonly emailTypes: readonly EmailRuleType[];
	readonly email: string;
	readonly requireTopLevelDomain: boolean;
	readonly allowDomainLiteral: boolean;
	readonly context: RequestContext;
	readonly execution: GuardrailExecutionOptions;
}

export type RateLimitAlgorithmConfig =
	| {
			readonly algorithm: 'TOKEN_BUCKET';
			readonly refillRate: PositiveInt;
			readonly interval: DurationSpec;
			readonly capacity: PositiveInt;
			readonly requested: PositiveInt;
	  }
	| {
			readonly algorithm: 'FIXED_WINDOW';
			readonly window: DurationSpec;
			readonly max: PositiveInt;
	  }
	| {
			readonly algorithm: 'SLIDING_WINDOW';
			readonly interval: DurationSpec;
			readonly max: PositiveInt;
	  };

export interface CustomCharacteristic {
	readonly name: string;
	readonly value: string;
}

export interface RateLimitRequest {
	readonly operation: 'rateLimit';
	readonly mode: RuleMode;
	readonly algorithmConfig: RateLimitAlgorithmConfig;
	readonly characteristic?: CustomCharacteristic;
	readonly context: RequestContext;
	readonly execution: GuardrailExecutionOptions;
}

export interface BotProtectionRequest {
	readonly operation: 'detectBot';
	readonly mode: RuleMode;
	readonly policy: RuleListPolicy;
	readonly bots: readonly string[];
	readonly context: RequestContext;
	readonly execution: GuardrailExecutionOptions;
}

export interface SensitiveInfoRequest {
	readonly operation: 'sensitiveInfo';
	readonly mode: RuleMode;
	readonly policy: RuleListPolicy;
	readonly entities: readonly BuiltinSensitiveInfoEntity[];
	readonly text: string;
	readonly redact: boolean;
	readonly redactionStyle: RedactionStyle;
	readonly context: RequestContext;
	readonly execution: GuardrailExecutionOptions;
}

export interface ShieldRequest {
	readonly operation: 'shield';
	readonly mode: RuleMode;
	readonly context: RequestContext;
	readonly execution: GuardrailExecutionOptions;
}

export interface PromptInjectionRequest {
	readonly operation: 'detectPromptInjection';
	readonly mode: RuleMode;
	readonly message: string;
	readonly context: RequestContext;
	readonly execution: GuardrailExecutionOptions;
}

export type GuardrailRequest =
	| EmailValidationRequest
	| RateLimitRequest
	| BotProtectionRequest
	| SensitiveInfoRequest
	| ShieldRequest
	| PromptInjectionRequest;
