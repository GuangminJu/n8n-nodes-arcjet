import { timingSafeEqual } from 'node:crypto';

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const CONTROL_OR_WHITESPACE = /[\u0000-\u0020\u007f]/;
const INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');

export class ApiKey {
	readonly #value: string;

	private constructor(value: string) {
		this.#value = value;
		Object.freeze(this);
	}

	static parse(raw: unknown): ApiKey | null {
		if (typeof raw !== 'string' || CONTROL_CHARS.test(raw)) {
			return null;
		}
		const trimmed = raw.trim();
		if (trimmed.length < 4 || CONTROL_OR_WHITESPACE.test(trimmed)) {
			return null;
		}
		return new ApiKey(trimmed);
	}

	withSecret<T>(use: (rawKey: string) => T): T {
		return use(this.#value);
	}

	matches(candidate: string): boolean {
		const left = Buffer.from(this.#value, 'utf8');
		const right = Buffer.from(candidate, 'utf8');
		if (left.length !== right.length) {
			return false;
		}
		return timingSafeEqual(left, right);
	}

	redactFrom(text: string, replacement = '[REDACTED]'): string {
		if (text.length === 0) {
			return text;
		}
		return text.split(this.#value).join(replacement);
	}

	toString(): string {
		return '[REDACTED]';
	}

	toJSON(): string {
		return '[REDACTED]';
	}

	[INSPECT_SYMBOL](): string {
		return 'ApiKey([REDACTED])';
	}
}
