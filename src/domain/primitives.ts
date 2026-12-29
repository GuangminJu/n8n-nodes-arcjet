import { isIP } from 'node:net';

export const DEFAULT_DECIDE_BASE_URL = 'https://decide.arcjet.com';
export const DEFAULT_TIMEOUT_MS = 2000;
export const MIN_TIMEOUT_MS = 100;
export const MAX_TIMEOUT_MS = 30_000;

export type ParseErrorCode =
	| 'INVALID_API_KEY'
	| 'INVALID_BASE_URL'
	| 'INVALID_TIMEOUT'
	| 'INVALID_HTTP_VERSION'
	| 'INVALID_OPERATION'
	| 'INVALID_MODE'
	| 'INVALID_FAILURE_POLICY'
	| 'INVALID_ON_DENY_ACTION'
	| 'INVALID_CLIENT_IP'
	| 'INVALID_HTTP_METHOD'
	| 'INVALID_REQUEST_PATH'
	| 'INVALID_EMAIL'
	| 'INVALID_EMAIL_RULES'
	| 'INVALID_RATE_LIMIT_ALGORITHM'
	| 'INVALID_DURATION'
	| 'INVALID_POSITIVE_INT'
	| 'INVALID_CHARACTERISTIC'
	| 'INVALID_BOT_RULES'
	| 'INVALID_USER_AGENT'
	| 'INVALID_SENSITIVE_INFO_RULES'
	| 'INVALID_SENSITIVE_INFO_TEXT'
	| 'INVALID_REDACTION_STYLE'
	| 'INVALID_PROMPT_MESSAGE';

export interface ParseError {
	readonly code: ParseErrorCode;
	readonly field: string;
	readonly message: string;
}

export type Result<T, E = ParseError> =
	| { readonly ok: true; readonly value: T }
	| { readonly ok: false; readonly error: E };

export function ok<T>(value: T): Result<T, never> {
	return { ok: true, value };
}

export function err<E>(error: E): Result<never, E> {
	return { ok: false, error };
}

export function parseError(code: ParseErrorCode, field: string, message: string): ParseError {
	return Object.freeze({ code, field, message });
}

export function assertNever(value: never): never {
	throw new Error(`Unexpected exhaustive value: ${String(value)}`);
}

export type RuleMode = 'LIVE' | 'DRY_RUN';
export type FailurePolicy = 'failOpen' | 'failClosed';
export type OnDenyAction = 'returnDecision' | 'throwError';
export type HttpVersion = '2' | '1.1';

const RAW_CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

export class DecideUrl {
	readonly #value: string;

	private constructor(value: string) {
		this.#value = value;
		Object.freeze(this);
	}

	static parse(raw: unknown): Result<DecideUrl> {
		if (raw === undefined || raw === null) {
			return ok(new DecideUrl(DEFAULT_DECIDE_BASE_URL));
		}
		if (typeof raw !== 'string') {
			return err(parseError('INVALID_BASE_URL', 'baseUrl', 'Decide API base URL must be a string'));
		}
		if (RAW_CONTROL_CHARS.test(raw)) {
			return err(
				parseError('INVALID_BASE_URL', 'baseUrl', 'Decide API base URL must not contain control characters'),
			);
		}
		const trimmed = raw.trim();
		if (trimmed === '') {
			return ok(new DecideUrl(DEFAULT_DECIDE_BASE_URL));
		}
		let parsed: URL;
		try {
			parsed = new URL(trimmed);
		} catch {
			return err(parseError('INVALID_BASE_URL', 'baseUrl', 'Decide API base URL is not a valid URL'));
		}
		if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
			return err(
				parseError('INVALID_BASE_URL', 'baseUrl', 'Decide API base URL must use http:// or https://'),
			);
		}
		if (parsed.username !== '' || parsed.password !== '') {
			return err(
				parseError(
					'INVALID_BASE_URL',
					'baseUrl',
					'Decide API base URL must not contain embedded credentials',
				),
			);
		}
		if (parsed.search !== '' || parsed.hash !== '') {
			return err(
				parseError(
					'INVALID_BASE_URL',
					'baseUrl',
					'Decide API base URL must not contain query parameters or fragments',
				),
			);
		}
		const normalizedPath = parsed.pathname.replace(/\/+$/, '');
		const normalized = `${parsed.origin}${normalizedPath}`;
		return ok(new DecideUrl(normalized));
	}

	get value(): string {
		return this.#value;
	}

	toString(): string {
		return this.#value;
	}
}

export class TimeoutMs {
	readonly #value: number;

	private constructor(value: number) {
		this.#value = value;
		Object.freeze(this);
	}

	static parse(raw: unknown): Result<TimeoutMs> {
		if (raw === undefined || raw === null || raw === '') {
			return ok(new TimeoutMs(DEFAULT_TIMEOUT_MS));
		}
		const num = typeof raw === 'number' ? raw : Number(raw);
		if (!Number.isInteger(num) || num < MIN_TIMEOUT_MS || num > MAX_TIMEOUT_MS) {
			return err(
				parseError(
					'INVALID_TIMEOUT',
					'timeoutMs',
					`Timeout must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS} ms`,
				),
			);
		}
		return ok(new TimeoutMs(num));
	}

	get value(): number {
		return this.#value;
	}
}

export class ClientIp {
	readonly #value: string;

	private constructor(value: string) {
		this.#value = value;
		Object.freeze(this);
	}

	static parse(raw: unknown, field = 'clientIp'): Result<ClientIp> {
		if (typeof raw !== 'string' || RAW_CONTROL_CHARS.test(raw)) {
			return err(
				parseError(
					'INVALID_CLIENT_IP',
					field,
					'Client IP address must be a valid IPv4 or IPv6 string without control characters',
				),
			);
		}
		const trimmed = raw.trim();
		if (trimmed.length === 0 || isIP(trimmed) === 0) {
			return err(
				parseError('INVALID_CLIENT_IP', field, 'Client IP address must be a valid IPv4 or IPv6 address'),
			);
		}
		return ok(new ClientIp(trimmed));
	}

	get value(): string {
		return this.#value;
	}
}

const DURATION_PATTERN = /^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/;

export class DurationSpec {
	readonly #value: string | number;

	private constructor(value: string | number) {
		this.#value = value;
		Object.freeze(this);
	}

	static parse(raw: unknown, field: string): Result<DurationSpec> {
		if (typeof raw === 'number') {
			if (!Number.isInteger(raw) || raw < 1 || raw > 31_536_000) {
				return err(
					parseError(
						'INVALID_DURATION',
						field,
						`${field} in seconds must be an integer between 1 and 31536000`,
					),
				);
			}
			return ok(new DurationSpec(raw));
		}
		if (typeof raw !== 'string') {
			return err(
				parseError(
					'INVALID_DURATION',
					field,
					`${field} must be a positive integer or duration string (e.g. "60s", "10m", "1h")`,
				),
			);
		}
		const trimmed = raw.trim();
		if (trimmed.length === 0) {
			return err(parseError('INVALID_DURATION', field, `${field} cannot be empty`));
		}
		if (/^\d+$/.test(trimmed)) {
			const seconds = Number(trimmed);
			if (!Number.isInteger(seconds) || seconds < 1 || seconds > 31_536_000) {
				return err(
					parseError(
						'INVALID_DURATION',
						field,
						`${field} in seconds must be an integer between 1 and 31536000`,
					),
				);
			}
			return ok(new DurationSpec(seconds));
		}
		const match = DURATION_PATTERN.exec(trimmed);
		if (!match) {
			return err(
				parseError(
					'INVALID_DURATION',
					field,
					`${field} must match Arcjet duration syntax such as "60s", "10m", "1h30m", or "1d"`,
				),
			);
		}
		const total =
			Number(match[1] ?? 0) * 86_400 +
			Number(match[2] ?? 0) * 3_600 +
			Number(match[3] ?? 0) * 60 +
			Number(match[4] ?? 0);
		if (!Number.isSafeInteger(total) || total < 1) {
			return err(parseError('INVALID_DURATION', field, `${field} must represent at least 1 second`));
		}
		return ok(new DurationSpec(trimmed));
	}

	get value(): string | number {
		return this.#value;
	}
}

export class PositiveInt {
	readonly #value: number;

	private constructor(value: number) {
		this.#value = value;
		Object.freeze(this);
	}

	static parse(raw: unknown, field: string): Result<PositiveInt> {
		const num = typeof raw === 'number' ? raw : typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN;
		if (!Number.isSafeInteger(num) || num < 1) {
			return err(parseError('INVALID_POSITIVE_INT', field, `${field} must be a positive integer`));
		}
		return ok(new PositiveInt(num));
	}

	get value(): number {
		return this.#value;
	}
}

export function parseRuleMode(raw: unknown): Result<RuleMode> {
	if (raw === 'LIVE' || raw === 'DRY_RUN') {
		return ok(raw);
	}
	return err(parseError('INVALID_MODE', 'mode', 'Mode must be either "LIVE" or "DRY_RUN"'));
}

export function parseFailurePolicy(raw: unknown): Result<FailurePolicy> {
	if (raw === undefined || raw === null || raw === '') {
		return ok('failOpen');
	}
	if (raw === 'failOpen' || raw === 'failClosed') {
		return ok(raw);
	}
	return err(
		parseError(
			'INVALID_FAILURE_POLICY',
			'failurePolicy',
			'Failure policy must be either "failOpen" or "failClosed"',
		),
	);
}

export function parseOnDenyAction(raw: unknown): Result<OnDenyAction> {
	if (raw === undefined || raw === null || raw === '') {
		return ok('returnDecision');
	}
	if (raw === 'returnDecision' || raw === 'throwError') {
		return ok(raw);
	}
	return err(
		parseError(
			'INVALID_ON_DENY_ACTION',
			'onDeny',
			'On-deny action must be either "returnDecision" or "throwError"',
		),
	);
}

export function parseHttpVersion(raw: unknown): Result<HttpVersion> {
	if (raw === undefined || raw === null || raw === '') {
		return ok('2');
	}
	if (raw === '2' || raw === '1.1') {
		return ok(raw);
	}
	return err(
		parseError('INVALID_HTTP_VERSION', 'httpVersion', 'HTTP version must be either "2" or "1.1"'),
	);
}
