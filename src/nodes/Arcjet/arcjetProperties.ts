import type { INodeProperties } from 'n8n-workflow';

export const arcjetNodeProperties: INodeProperties[] = [
	{
		displayName: 'Operation',
		name: 'operation',
		type: 'options',
		noDataExpression: true,
		default: 'sensitiveInfo',
		options: [
			{
				name: 'Sensitive Info & PII Redaction',
				value: 'sensitiveInfo',
				description:
					'Detect and optionally redact emails, phone numbers, IP addresses, and credit card numbers locally before LLM calls',
				action: 'Detect and redact sensitive information',
			},
			{
				name: 'Validate Email',
				value: 'validateEmail',
				description: 'Validate email syntax, disposable providers, free providers, and MX records',
				action: 'Validate an email address',
			},
			{
				name: 'Rate Limit',
				value: 'rateLimit',
				description: 'Enforce token bucket, fixed window, or sliding window rate limits',
				action: 'Check rate limit',
			},
			{
				name: 'Detect Bot',
				value: 'detectBot',
				description: 'Detect and allow or deny automated clients, crawlers, and AI agents',
				action: 'Detect bots on request',
			},
			{
				name: 'Shield WAF',
				value: 'shield',
				description: 'Protect workflows against OWASP Top 10 and suspicious request patterns',
				action: 'Evaluate Shield WAF protection',
			},
			{
				name: 'Detect Prompt Injection',
				value: 'detectPromptInjection',
				description: 'Analyze an LLM prompt for jailbreak and prompt injection attempts',
				action: 'Detect prompt injection in text',
			},
		],
	},
	{
		displayName: 'Mode',
		name: 'mode',
		type: 'options',
		default: 'LIVE',
		options: [
			{
				name: 'Live (Enforce)',
				value: 'LIVE',
				description: 'Deny requests that violate the rule',
			},
			{
				name: 'Dry Run (Observe / Redact Only)',
				value: 'DRY_RUN',
				description:
					'Allow requests while reporting rule matches (ideal for PII redaction before an LLM)',
			},
		],
		description: 'Whether Arcjet enforces blocks (LIVE) or observes without blocking (DRY_RUN)',
	},

	// -------------------------------------------------------------------------
	// Sensitive Info & PII Redaction
	// -------------------------------------------------------------------------
	{
		displayName: 'Text to Inspect',
		name: 'text',
		type: 'string',
		typeOptions: {
			rows: 4,
		},
		required: true,
		default: '',
		placeholder: '={{$json.body.message}}',
		description: 'Prompt or payload text to scan locally via Arcjet WebAssembly (never leaves your host)',
		displayOptions: {
			show: {
				operation: ['sensitiveInfo'],
			},
		},
	},
	{
		displayName: 'Entity Policy',
		name: 'sensitiveInfoPolicy',
		type: 'options',
		default: 'deny',
		options: [
			{
				name: 'Deny Listed Entities',
				value: 'deny',
				description: 'Flag and/or redact only the selected entity types',
			},
			{
				name: 'Allow Listed Entities Only',
				value: 'allow',
				description: 'Allow only the selected entity types and flag all other built-in PII types',
			},
		],
		displayOptions: {
			show: {
				operation: ['sensitiveInfo'],
			},
		},
	},
	{
		displayName: 'Sensitive Info Entities',
		name: 'sensitiveInfoEntities',
		type: 'multiOptions',
		default: ['EMAIL', 'PHONE_NUMBER', 'CREDIT_CARD_NUMBER', 'IP_ADDRESS'],
		options: [
			{ name: 'Email Address', value: 'EMAIL' },
			{ name: 'Phone Number', value: 'PHONE_NUMBER' },
			{ name: 'Credit Card Number', value: 'CREDIT_CARD_NUMBER' },
			{ name: 'IP Address', value: 'IP_ADDRESS' },
		],
		description: 'Built-in PII entity types detected locally by @arcjet/analyze WebAssembly',
		displayOptions: {
			show: {
				operation: ['sensitiveInfo'],
			},
		},
	},
	{
		displayName: 'Redact Detected PII',
		name: 'redact',
		type: 'boolean',
		default: true,
		description: 'Whether to output redactedText with detected sensitive spans scrubbed',
		displayOptions: {
			show: {
				operation: ['sensitiveInfo'],
			},
		},
	},
	{
		displayName: 'Redaction Style',
		name: 'redactionStyle',
		type: 'options',
		default: 'typedPlaceholder',
		options: [
			{
				name: 'Typed Placeholder ([REDACTED_EMAIL])',
				value: 'typedPlaceholder',
			},
			{
				name: 'Generic Placeholder ([REDACTED])',
				value: 'genericPlaceholder',
			},
			{
				name: 'Asterisk Mask (***)',
				value: 'mask',
			},
		],
		displayOptions: {
			show: {
				operation: ['sensitiveInfo'],
				redact: [true],
			},
		},
	},

	// -------------------------------------------------------------------------
	// Validate Email
	// -------------------------------------------------------------------------
	{
		displayName: 'Email Address',
		name: 'email',
		type: 'string',
		required: true,
		default: '',
		placeholder: '={{$json.body.email}}',
		description: 'Email address to validate',
		displayOptions: {
			show: {
				operation: ['validateEmail'],
			},
		},
	},
	{
		displayName: 'Email Rule Policy',
		name: 'emailPolicy',
		type: 'options',
		default: 'deny',
		options: [
			{ name: 'Deny Selected Types', value: 'deny' },
			{ name: 'Allow Selected Types Only', value: 'allow' },
		],
		displayOptions: {
			show: {
				operation: ['validateEmail'],
			},
		},
	},
	{
		displayName: 'Email Types',
		name: 'emailTypes',
		type: 'multiOptions',
		default: ['DISPOSABLE', 'INVALID', 'NO_MX_RECORDS'],
		options: [
			{ name: 'Disposable', value: 'DISPOSABLE' },
			{ name: 'Free Provider', value: 'FREE' },
			{ name: 'Invalid Syntax', value: 'INVALID' },
			{ name: 'No MX Records', value: 'NO_MX_RECORDS' },
			{ name: 'No Gravatar', value: 'NO_GRAVATAR' },
		],
		displayOptions: {
			show: {
				operation: ['validateEmail'],
			},
		},
	},
	{
		displayName: 'Require Top-Level Domain',
		name: 'requireTopLevelDomain',
		type: 'boolean',
		default: true,
		description: 'Whether single-segment domains like user@localhost are considered invalid',
		displayOptions: {
			show: {
				operation: ['validateEmail'],
			},
		},
	},
	{
		displayName: 'Allow Domain Literal',
		name: 'allowDomainLiteral',
		type: 'boolean',
		default: false,
		description: 'Whether IP domain literals like user@[192.0.2.1] are allowed',
		displayOptions: {
			show: {
				operation: ['validateEmail'],
			},
		},
	},

	// -------------------------------------------------------------------------
	// Rate Limit
	// -------------------------------------------------------------------------
	{
		displayName: 'Algorithm',
		name: 'rateLimitAlgorithm',
		type: 'options',
		default: 'TOKEN_BUCKET',
		options: [
			{ name: 'Token Bucket', value: 'TOKEN_BUCKET' },
			{ name: 'Fixed Window', value: 'FIXED_WINDOW' },
			{ name: 'Sliding Window', value: 'SLIDING_WINDOW' },
		],
		displayOptions: {
			show: {
				operation: ['rateLimit'],
			},
		},
	},
	{
		displayName: 'Refill Rate',
		name: 'refillRate',
		type: 'number',
		default: 5,
		typeOptions: { minValue: 1 },
		description: 'Number of tokens added to the bucket each interval',
		displayOptions: {
			show: {
				operation: ['rateLimit'],
				rateLimitAlgorithm: ['TOKEN_BUCKET'],
			},
		},
	},
	{
		displayName: 'Interval',
		name: 'interval',
		type: 'string',
		default: '60s',
		description: 'Duration string (e.g. "60s", "10m", "1h") or integer seconds',
		displayOptions: {
			show: {
				operation: ['rateLimit'],
				rateLimitAlgorithm: ['TOKEN_BUCKET', 'SLIDING_WINDOW'],
			},
		},
	},
	{
		displayName: 'Capacity',
		name: 'capacity',
		type: 'number',
		default: 10,
		typeOptions: { minValue: 1 },
		description: 'Maximum number of tokens the bucket can hold',
		displayOptions: {
			show: {
				operation: ['rateLimit'],
				rateLimitAlgorithm: ['TOKEN_BUCKET'],
			},
		},
	},
	{
		displayName: 'Requested Tokens',
		name: 'requested',
		type: 'number',
		default: 1,
		typeOptions: { minValue: 1 },
		description: 'Tokens to deduct for this workflow execution (e.g. estimated LLM tokens or 1 per call)',
		displayOptions: {
			show: {
				operation: ['rateLimit'],
				rateLimitAlgorithm: ['TOKEN_BUCKET'],
			},
		},
	},
	{
		displayName: 'Window',
		name: 'window',
		type: 'string',
		default: '60s',
		description: 'Fixed time window duration (e.g. "60s", "10m", "1h")',
		displayOptions: {
			show: {
				operation: ['rateLimit'],
				rateLimitAlgorithm: ['FIXED_WINDOW'],
			},
		},
	},
	{
		displayName: 'Max Requests',
		name: 'max',
		type: 'number',
		default: 60,
		typeOptions: { minValue: 1 },
		description: 'Maximum requests allowed within the window or interval',
		displayOptions: {
			show: {
				operation: ['rateLimit'],
				rateLimitAlgorithm: ['FIXED_WINDOW', 'SLIDING_WINDOW'],
			},
		},
	},
	{
		displayName: 'Custom Characteristic Name',
		name: 'characteristicName',
		type: 'string',
		default: '',
		placeholder: 'userId',
		description: 'Optional custom characteristic name (leave empty to rate limit by client IP)',
		displayOptions: {
			show: {
				operation: ['rateLimit'],
			},
		},
	},
	{
		displayName: 'Custom Characteristic Value',
		name: 'characteristicValue',
		type: 'string',
		default: '',
		placeholder: '={{$json.body.userId}}',
		description: 'Value for the custom rate limit characteristic',
		displayOptions: {
			show: {
				operation: ['rateLimit'],
			},
		},
	},

	// -------------------------------------------------------------------------
	// Detect Bot
	// -------------------------------------------------------------------------
	{
		displayName: 'Bot Policy',
		name: 'botPolicy',
		type: 'options',
		default: 'allow',
		options: [
			{
				name: 'Allow Listed Bots Only',
				value: 'allow',
				description: 'Allow only listed bots/categories and deny all other detected bots (empty blocks all bots)',
			},
			{
				name: 'Deny Listed Bots',
				value: 'deny',
				description: 'Deny listed bots/categories and allow all other detected bots',
			},
		],
		displayOptions: {
			show: {
				operation: ['detectBot'],
			},
		},
	},
	{
		displayName: 'Bots & Categories',
		name: 'bots',
		type: 'string',
		default: '',
		placeholder: 'CATEGORY:SEARCH_ENGINE, CURL',
		description: 'Comma-separated Arcjet bot identifiers or categories (leave empty with Allow to block all bots)',
		displayOptions: {
			show: {
				operation: ['detectBot'],
			},
		},
	},

	// -------------------------------------------------------------------------
	// Prompt Injection
	// -------------------------------------------------------------------------
	{
		displayName: 'Prompt Message',
		name: 'promptMessage',
		type: 'string',
		typeOptions: {
			rows: 4,
		},
		required: true,
		default: '',
		placeholder: '={{$json.redactedText || $json.body.message}}',
		description: 'User prompt text to analyze for prompt injection attempts via Arcjet Cloud',
		displayOptions: {
			show: {
				operation: ['detectPromptInjection'],
			},
		},
	},

	// -------------------------------------------------------------------------
	// Shared Request Context & Guardrail Options
	// -------------------------------------------------------------------------
	{
		displayName: 'Client IP',
		name: 'clientIp',
		type: 'string',
		default: '127.0.0.1',
		placeholder: '={{$json.headers["x-forwarded-for"] || "127.0.0.1"}}',
		description: 'Client IPv4 or IPv6 address associated with the incoming webhook or user request',
	},
	{
		displayName: 'User-Agent',
		name: 'userAgent',
		type: 'string',
		default: '',
		placeholder: '={{$json.headers["user-agent"]}}',
		description: 'HTTP User-Agent header (required for Detect Bot)',
	},
	{
		displayName: 'Additional Options',
		name: 'options',
		type: 'collection',
		placeholder: 'Add Option',
		default: {},
		options: [
			{
				displayName: 'Failure Policy',
				name: 'failurePolicy',
				type: 'options',
				default: 'failOpen',
				options: [
					{
						name: 'Fail Open (Allow on API Error)',
						value: 'failOpen',
						description: 'Keep workflow running with allowed: true and error details if Arcjet errors',
					},
					{
						name: 'Fail Closed (Deny on API Error)',
						value: 'failClosed',
						description: 'Set allowed: false and denied: true if Arcjet returns an error or times out',
					},
				],
			},
			{
				displayName: 'On Deny Behavior',
				name: 'onDeny',
				type: 'options',
				default: 'returnDecision',
				options: [
					{
						name: 'Return Decision JSON',
						value: 'returnDecision',
						description: 'Emit structured guardrail decision so downstream IF/Switch nodes can branch',
					},
					{
						name: 'Throw Node Error',
						value: 'throwError',
						description: 'Stop execution immediately with an error when denied (honors Continue On Fail)',
					},
				],
			},
			{
				displayName: 'Include Input Data',
				name: 'includeInputData',
				type: 'boolean',
				default: false,
				description: 'Attach the original incoming item JSON under the "input" property',
			},
			{
				displayName: 'HTTP Method',
				name: 'method',
				type: 'options',
				default: 'POST',
				options: [
					{ name: 'GET', value: 'GET' },
					{ name: 'POST', value: 'POST' },
					{ name: 'PUT', value: 'PUT' },
					{ name: 'PATCH', value: 'PATCH' },
					{ name: 'DELETE', value: 'DELETE' },
					{ name: 'HEAD', value: 'HEAD' },
					{ name: 'OPTIONS', value: 'OPTIONS' },
				],
			},
			{
				displayName: 'Request Host',
				name: 'host',
				type: 'string',
				default: 'n8n.local',
			},
			{
				displayName: 'Request Path',
				name: 'path',
				type: 'string',
				default: '/webhook',
			},
		],
	},
];
