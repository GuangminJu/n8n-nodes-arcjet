import { ApiKey } from '../domain/apiKey';
import type { ArcjetConfig } from '../domain/guardrailRequest';
import {
	DecideUrl,
	TimeoutMs,
	err,
	ok,
	parseError,
	parseHttpVersion,
	type Result,
} from '../domain/primitives';

export interface RawArcjetCredentials {
	readonly apiKey?: unknown;
	readonly baseUrl?: unknown;
	readonly timeoutMs?: unknown;
	readonly httpVersion?: unknown;
}

export function parseArcjetConfig(raw: RawArcjetCredentials | null | undefined): Result<ArcjetConfig> {
	if (raw === null || raw === undefined || typeof raw !== 'object') {
		return err(parseError('INVALID_API_KEY', 'apiKey', 'Arcjet credentials are missing'));
	}

	const apiKey = ApiKey.parse(raw.apiKey);
	if (apiKey === null) {
		return err(
			parseError(
				'INVALID_API_KEY',
				'apiKey',
				'Arcjet API key must be a non-empty key without whitespace or control characters',
			),
		);
	}

	const baseUrl = DecideUrl.parse(raw.baseUrl);
	if (!baseUrl.ok) {
		return baseUrl;
	}

	const timeoutMs = TimeoutMs.parse(raw.timeoutMs);
	if (!timeoutMs.ok) {
		return timeoutMs;
	}

	const httpVersion = parseHttpVersion(raw.httpVersion);
	if (!httpVersion.ok) {
		return httpVersion;
	}

	return ok(
		Object.freeze({
			apiKey,
			baseUrl: baseUrl.value,
			timeoutMs: timeoutMs.value,
			httpVersion: httpVersion.value,
		}),
	);
}
