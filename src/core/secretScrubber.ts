import type { ApiKey } from '../domain/apiKey';

const ARCJET_KEY_PATTERN = /ajkey_[A-Za-z0-9_\-./+=]{4,}/g;
const BEARER_TOKEN_PATTERN = /\bBearer\s+[A-Za-z0-9_\-./+=]{4,}/gi;

export function scrubSecrets(text: string, apiKey?: ApiKey): string {
	let cleaned = apiKey ? apiKey.redactFrom(text, '[REDACTED]') : text;
	cleaned = cleaned.replace(ARCJET_KEY_PATTERN, '[REDACTED]');
	cleaned = cleaned.replace(BEARER_TOKEN_PATTERN, 'Bearer [REDACTED]');
	return cleaned;
}

export function scrubErrorMessage(error: unknown, apiKey?: ApiKey): string {
	let raw: string;
	if (error instanceof Error) {
		raw = error.message;
	} else if (typeof error === 'string') {
		raw = error;
	} else if (
		typeof error === 'object' &&
		error !== null &&
		'message' in error &&
		typeof (error as { message: unknown }).message === 'string'
	) {
		raw = (error as { message: string }).message;
	} else {
		raw = 'Unknown Arcjet guardrail error';
	}
	return scrubSecrets(raw, apiKey);
}
