import {
	BUILTIN_SENSITIVE_INFO_ENTITIES,
	EMAIL_RULE_TYPES,
	type BuiltinSensitiveInfoEntity,
	type CustomCharacteristic,
	type EmailRuleType,
	type GuardrailExecutionOptions,
	type GuardrailOperation,
	type GuardrailRequest,
	type RateLimitAlgorithmConfig,
	type RedactionStyle,
	type RequestContext,
	type RuleListPolicy,
} from '../domain/guardrailRequest';
import {
	ClientIp,
	DurationSpec,
	PositiveInt,
	assertNever,
	err,
	ok,
	parseError,
	parseFailurePolicy,
	parseOnDenyAction,
	parseRuleMode,
	type Result,
} from '../domain/primitives';

export interface RawGuardrailInput {
	readonly operation?: unknown;
	readonly mode?: unknown;
	readonly failurePolicy?: unknown;
	readonly onDeny?: unknown;
	readonly includeInputData?: unknown;
	readonly clientIp?: unknown;
	readonly method?: unknown;
	readonly host?: unknown;
	readonly path?: unknown;
	readonly userAgent?: unknown;
	readonly headers?: unknown;
	// Email validation
	readonly email?: unknown;
	readonly emailPolicy?: unknown;
	readonly emailTypes?: unknown;
	readonly requireTopLevelDomain?: unknown;
	readonly allowDomainLiteral?: unknown;
	// Rate limit
	readonly rateLimitAlgorithm?: unknown;
	readonly refillRate?: unknown;
	readonly interval?: unknown;
	readonly capacity?: unknown;
	readonly requested?: unknown;
	readonly window?: unknown;
	readonly max?: unknown;
	readonly characteristicName?: unknown;
	readonly characteristicValue?: unknown;
	// Bot protection
	readonly botPolicy?: unknown;
	readonly bots?: unknown;
	// Sensitive info
	readonly sensitiveInfoPolicy?: unknown;
	readonly sensitiveInfoEntities?: unknown;
	readonly text?: unknown;
	readonly redact?: unknown;
	readonly redactionStyle?: unknown;
	// Prompt injection
	readonly promptMessage?: unknown;
}

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const ALLOWED_HTTP_METHODS = new Set([
	'GET',
	'POST',
	'PUT',
	'PATCH',
	'DELETE',
	'HEAD',
	'OPTIONS',
]);
const EMAIL_TYPE_SET = new Set<string>(EMAIL_RULE_TYPES);
const SENSITIVE_ENTITY_SET = new Set<string>(BUILTIN_SENSITIVE_INFO_ENTITIES);
const SIGNED_BOT_PREFIX = 'SIGNED_BOT:';
const SIGNED_BOT_PATH = '/.well-known/http-message-signatures-directory';

function parseOperation(raw: unknown): Result<GuardrailOperation> {
	switch (raw) {
		case 'validateEmail':
		case 'rateLimit':
		case 'detectBot':
		case 'sensitiveInfo':
		case 'shield':
		case 'detectPromptInjection':
			return ok(raw);
		default:
			return err(
				parseError(
					'INVALID_OPERATION',
					'operation',
					'Operation must be one of validateEmail, rateLimit, detectBot, sensitiveInfo, shield, or detectPromptInjection',
				),
			);
	}
}

function parseListPolicy(raw: unknown, field: string, defaultPolicy: RuleListPolicy): Result<RuleListPolicy> {
	if (raw === undefined || raw === null || raw === '') {
		return ok(defaultPolicy);
	}
	if (raw === 'deny' || raw === 'allow') {
		return ok(raw);
	}
	return err(
		parseError(
			field === 'emailPolicy'
				? 'INVALID_EMAIL_RULES'
				: field === 'botPolicy'
					? 'INVALID_BOT_RULES'
					: 'INVALID_SENSITIVE_INFO_RULES',
			field,
			`${field} must be either "deny" or "allow"`,
		),
	);
}

function parseStringList(raw: unknown): string[] | null {
	if (raw === undefined || raw === null) {
		return [];
	}
	if (Array.isArray(raw)) {
		const items: string[] = [];
		for (const item of raw) {
			if (typeof item !== 'string') {
				return null;
			}
			const trimmed = item.trim();
			if (trimmed.length > 0) {
				items.push(trimmed);
			}
		}
		return items;
	}
	if (typeof raw === 'string') {
		return raw
			.split(',')
			.map((part) => part.trim())
			.filter((part) => part.length > 0);
	}
	return null;
}

function parseHeaders(raw: unknown): Record<string, string> {
	const result: Record<string, string> = {};
	if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) {
		return result;
	}
	for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
		const name = key.trim().toLowerCase();
		if (name.length === 0 || CONTROL_CHARS.test(name)) {
			continue;
		}
		if (typeof value === 'string' && !CONTROL_CHARS.test(value)) {
			result[name] = value;
		}
	}
	return result;
}

function parseRequestContext(raw: RawGuardrailInput, requireUserAgent: boolean): Result<RequestContext> {
	const clientIp = ClientIp.parse(raw.clientIp ?? '127.0.0.1', 'clientIp');
	if (!clientIp.ok) {
		return clientIp;
	}

	const rawMethod = typeof raw.method === 'string' && raw.method.trim() !== '' ? raw.method.trim().toUpperCase() : 'POST';
	if (!ALLOWED_HTTP_METHODS.has(rawMethod)) {
		return err(
			parseError(
				'INVALID_HTTP_METHOD',
				'method',
				'HTTP method must be one of GET, POST, PUT, PATCH, DELETE, HEAD, or OPTIONS',
			),
		);
	}

	if (typeof raw.host === 'string' && CONTROL_CHARS.test(raw.host)) {
		return err(parseError('INVALID_REQUEST_PATH', 'host', 'Host header must not contain control characters'));
	}
	const rawHost = typeof raw.host === 'string' && raw.host.trim() !== '' ? raw.host.trim() : 'n8n.local';

	if (typeof raw.path === 'string' && CONTROL_CHARS.test(raw.path)) {
		return err(
			parseError('INVALID_REQUEST_PATH', 'path', 'Request path must start with "/" and contain no control characters'),
		);
	}
	const rawPath = typeof raw.path === 'string' && raw.path.trim() !== '' ? raw.path.trim() : '/webhook';
	if (!rawPath.startsWith('/')) {
		return err(
			parseError('INVALID_REQUEST_PATH', 'path', 'Request path must start with "/" and contain no control characters'),
		);
	}

	if (typeof raw.userAgent === 'string' && CONTROL_CHARS.test(raw.userAgent)) {
		return err(
			parseError('INVALID_USER_AGENT', 'userAgent', 'User-Agent must not contain control characters'),
		);
	}
	const userAgentInput = typeof raw.userAgent === 'string' ? raw.userAgent.trim() : '';
	if (requireUserAgent && userAgentInput.length === 0) {
		return err(
			parseError('INVALID_USER_AGENT', 'userAgent', 'Detect Bot requires a non-empty User-Agent header'),
		);
	}
	const userAgent = userAgentInput.length > 0 ? userAgentInput : 'n8n-nodes-arcjet/0.1.0';

	const headers = parseHeaders(raw.headers);
	headers['user-agent'] = userAgent;
	if (!headers.host) {
		headers.host = rawHost;
	}

	return ok(
		Object.freeze({
			clientIp: clientIp.value,
			method: rawMethod,
			host: rawHost,
			path: rawPath,
			userAgent,
			headers: Object.freeze(headers),
		}),
	);
}

function parseRedactionStyle(raw: unknown): Result<RedactionStyle> {
	if (raw === undefined || raw === null || raw === '') {
		return ok('typedPlaceholder');
	}
	if (raw === 'typedPlaceholder' || raw === 'genericPlaceholder' || raw === 'mask') {
		return ok(raw);
	}
	return err(
		parseError(
			'INVALID_REDACTION_STYLE',
			'redactionStyle',
			'Redaction style must be typedPlaceholder, genericPlaceholder, or mask',
		),
	);
}

function parseCharacteristic(
	rawName: unknown,
	rawValue: unknown,
): Result<CustomCharacteristic | undefined> {
	const name = typeof rawName === 'string' ? rawName.trim() : '';
	const value = typeof rawValue === 'string' ? rawValue.trim() : '';
	if (name.length === 0 && value.length === 0) {
		return ok(undefined);
	}
	if (name.length === 0 || value.length === 0) {
		return err(
			parseError(
				'INVALID_CHARACTERISTIC',
				'characteristicName',
				'Both characteristic name and value must be provided together',
			),
		);
	}
	if (CONTROL_CHARS.test(name) || CONTROL_CHARS.test(value)) {
		return err(
			parseError(
				'INVALID_CHARACTERISTIC',
				'characteristicName',
				'Characteristic name and value must not contain control characters',
			),
		);
	}
	return ok(Object.freeze({ name, value }));
}

function validateBotIdentifier(bot: string): boolean {
	if (CONTROL_CHARS.test(bot) || bot.length === 0) {
		return false;
	}
	if (bot === 'SIGNED_BOT' || bot.startsWith(SIGNED_BOT_PREFIX)) {
		if (!bot.startsWith(SIGNED_BOT_PREFIX)) {
			return false;
		}
		try {
			const parsed = new URL(bot.slice(SIGNED_BOT_PREFIX.length));
			return (
				parsed.protocol === 'https:' &&
				parsed.pathname === SIGNED_BOT_PATH &&
				parsed.search === '' &&
				parsed.hash === ''
			);
		} catch {
			return false;
		}
	}
	return true;
}

export function parseGuardrailRequest(raw: RawGuardrailInput): Result<GuardrailRequest> {
	const operation = parseOperation(raw.operation);
	if (!operation.ok) {
		return operation;
	}

	const mode = parseRuleMode(raw.mode ?? 'LIVE');
	if (!mode.ok) {
		return mode;
	}

	const failurePolicy = parseFailurePolicy(raw.failurePolicy);
	if (!failurePolicy.ok) {
		return failurePolicy;
	}

	const onDeny = parseOnDenyAction(raw.onDeny);
	if (!onDeny.ok) {
		return onDeny;
	}

	const execution: GuardrailExecutionOptions = Object.freeze({
		failurePolicy: failurePolicy.value,
		onDeny: onDeny.value,
		includeInputData: raw.includeInputData === true,
	});

	const context = parseRequestContext(raw, operation.value === 'detectBot');
	if (!context.ok) {
		return context;
	}

	switch (operation.value) {
		case 'validateEmail': {
			if (typeof raw.email !== 'string' || CONTROL_CHARS.test(raw.email)) {
				return err(
					parseError('INVALID_EMAIL', 'email', 'Email address must be a non-empty string without control characters'),
				);
			}
			const email = raw.email.trim();
			if (email.length === 0) {
				return err(
					parseError('INVALID_EMAIL', 'email', 'Email address must be a non-empty string without control characters'),
				);
			}

			const policy = parseListPolicy(raw.emailPolicy, 'emailPolicy', 'deny');
			if (!policy.ok) {
				return policy;
			}

			const parsedTypes = parseStringList(raw.emailTypes);
			if (parsedTypes === null) {
				return err(
					parseError('INVALID_EMAIL_RULES', 'emailTypes', 'Email types must be an array or comma-separated list of strings'),
				);
			}
			const typed: EmailRuleType[] = [];
			for (const entry of parsedTypes) {
				if (!EMAIL_TYPE_SET.has(entry)) {
					return err(
						parseError(
							'INVALID_EMAIL_RULES',
							'emailTypes',
							`Unsupported email rule type "${entry}". Expected DISPOSABLE, FREE, NO_MX_RECORDS, NO_GRAVATAR, or INVALID`,
						),
					);
				}
				typed.push(entry as EmailRuleType);
			}

			return ok({
				operation: 'validateEmail',
				mode: mode.value,
				policy: policy.value,
				emailTypes: Object.freeze(typed),
				email,
				requireTopLevelDomain: raw.requireTopLevelDomain !== false,
				allowDomainLiteral: raw.allowDomainLiteral === true,
				context: context.value,
				execution,
			});
		}

		case 'rateLimit': {
			const characteristic = parseCharacteristic(raw.characteristicName, raw.characteristicValue);
			if (!characteristic.ok) {
				return characteristic;
			}

			const rawAlgorithm = raw.rateLimitAlgorithm ?? 'TOKEN_BUCKET';
			let algorithmConfig: RateLimitAlgorithmConfig;
			if (rawAlgorithm === 'TOKEN_BUCKET') {
				const refillRate = PositiveInt.parse(raw.refillRate, 'refillRate');
				if (!refillRate.ok) return refillRate;
				const interval = DurationSpec.parse(raw.interval, 'interval');
				if (!interval.ok) return interval;
				const capacity = PositiveInt.parse(raw.capacity, 'capacity');
				if (!capacity.ok) return capacity;
				const requested = PositiveInt.parse(raw.requested ?? 1, 'requested');
				if (!requested.ok) return requested;
				algorithmConfig = Object.freeze({
					algorithm: 'TOKEN_BUCKET',
					refillRate: refillRate.value,
					interval: interval.value,
					capacity: capacity.value,
					requested: requested.value,
				});
			} else if (rawAlgorithm === 'FIXED_WINDOW') {
				const window = DurationSpec.parse(raw.window, 'window');
				if (!window.ok) return window;
				const max = PositiveInt.parse(raw.max, 'max');
				if (!max.ok) return max;
				algorithmConfig = Object.freeze({
					algorithm: 'FIXED_WINDOW',
					window: window.value,
					max: max.value,
				});
			} else if (rawAlgorithm === 'SLIDING_WINDOW') {
				const interval = DurationSpec.parse(raw.interval, 'interval');
				if (!interval.ok) return interval;
				const max = PositiveInt.parse(raw.max, 'max');
				if (!max.ok) return max;
				algorithmConfig = Object.freeze({
					algorithm: 'SLIDING_WINDOW',
					interval: interval.value,
					max: max.value,
				});
			} else {
				return err(
					parseError(
						'INVALID_RATE_LIMIT_ALGORITHM',
						'rateLimitAlgorithm',
						'Rate limit algorithm must be TOKEN_BUCKET, FIXED_WINDOW, or SLIDING_WINDOW',
					),
				);
			}

			return ok({
				operation: 'rateLimit',
				mode: mode.value,
				algorithmConfig,
				...(characteristic.value !== undefined ? { characteristic: characteristic.value } : {}),
				context: context.value,
				execution,
			});
		}

		case 'detectBot': {
			const policy = parseListPolicy(raw.botPolicy, 'botPolicy', 'allow');
			if (!policy.ok) {
				return policy;
			}
			const bots = parseStringList(raw.bots);
			if (bots === null) {
				return err(
					parseError('INVALID_BOT_RULES', 'bots', 'Bot list must be an array or comma-separated list of strings'),
				);
			}
			for (const bot of bots) {
				if (!validateBotIdentifier(bot)) {
					return err(
						parseError(
							'INVALID_BOT_RULES',
							'bots',
							`Invalid bot identifier "${bot}"`,
						),
					);
				}
			}

			return ok({
				operation: 'detectBot',
				mode: mode.value,
				policy: policy.value,
				bots: Object.freeze(bots),
				context: context.value,
				execution,
			});
		}

		case 'sensitiveInfo': {
			if (typeof raw.text !== 'string' || raw.text.length === 0) {
				return err(
					parseError(
						'INVALID_SENSITIVE_INFO_TEXT',
						'text',
						'Text to inspect for sensitive information must be a non-empty string',
					),
				);
			}

			const policy = parseListPolicy(raw.sensitiveInfoPolicy, 'sensitiveInfoPolicy', 'deny');
			if (!policy.ok) {
				return policy;
			}

			const parsedEntities = parseStringList(raw.sensitiveInfoEntities);
			if (parsedEntities === null) {
				return err(
					parseError(
						'INVALID_SENSITIVE_INFO_RULES',
						'sensitiveInfoEntities',
						'Sensitive info entities must be an array or comma-separated list',
					),
				);
			}
			const entities: BuiltinSensitiveInfoEntity[] = [];
			for (const entity of parsedEntities) {
				if (!SENSITIVE_ENTITY_SET.has(entity)) {
					return err(
						parseError(
							'INVALID_SENSITIVE_INFO_RULES',
							'sensitiveInfoEntities',
							`Unsupported built-in sensitive info entity "${entity}". Expected EMAIL, PHONE_NUMBER, IP_ADDRESS, or CREDIT_CARD_NUMBER`,
						),
					);
				}
				entities.push(entity as BuiltinSensitiveInfoEntity);
			}

			const redactionStyle = parseRedactionStyle(raw.redactionStyle);
			if (!redactionStyle.ok) {
				return redactionStyle;
			}

			return ok({
				operation: 'sensitiveInfo',
				mode: mode.value,
				policy: policy.value,
				entities: Object.freeze(entities),
				text: raw.text,
				redact: raw.redact !== false,
				redactionStyle: redactionStyle.value,
				context: context.value,
				execution,
			});
		}

		case 'shield': {
			return ok({
				operation: 'shield',
				mode: mode.value,
				context: context.value,
				execution,
			});
		}

		case 'detectPromptInjection': {
			if (typeof raw.promptMessage !== 'string' || raw.promptMessage.trim().length === 0) {
				return err(
					parseError(
						'INVALID_PROMPT_MESSAGE',
						'promptMessage',
						'Prompt message must be a non-empty string',
					),
				);
			}

			return ok({
				operation: 'detectPromptInjection',
				mode: mode.value,
				message: raw.promptMessage,
				context: context.value,
				execution,
			});
		}

		default:
			return assertNever(operation.value);
	}
}
