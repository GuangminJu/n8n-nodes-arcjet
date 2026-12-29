import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { describe, it } from 'node:test';
import util from 'node:util';

const require = createRequire(import.meta.url);
const {
	ApiKey,
	ClientIp,
	DEFAULT_DECIDE_BASE_URL,
	DEFAULT_TIMEOUT_MS,
	DecideUrl,
	DurationSpec,
	PositiveInt,
	TimeoutMs,
	parseArcjetConfig,
	parseGuardrailRequest,
} = require('../dist/index.js');

describe('ApiKey opaque secret guarantees', () => {
	it('never exposes raw secret in string coercion, JSON, inspect, or property enumeration', () => {
		const raw = 'ajkey_super_secret_token_987654321';
		const key = ApiKey.parse(raw);
		assert.ok(key !== null);

		assert.equal(String(key), '[REDACTED]');
		assert.equal(`${key}`, '[REDACTED]');
		assert.equal(JSON.stringify({ apiKey: key }), '{"apiKey":"[REDACTED]"}');
		assert.equal(util.inspect(key), 'ApiKey([REDACTED])');
		assert.deepEqual(Object.keys(key), []);
		assert.deepEqual(Object.getOwnPropertyNames(key), []);
		assert.equal(Object.isFrozen(key), true);

		assert.equal(String(key).includes(raw), false);
		assert.equal(JSON.stringify(key).includes(raw), false);
		assert.equal(util.inspect(key).includes(raw), false);
	});

	it('supports constant-time matching, scoped access, and redaction without a raw getter', () => {
		const raw = 'ajkey_constant_time_check_42';
		const key = ApiKey.parse(`  ${raw}  `);
		assert.ok(key !== null);

		assert.equal(key.matches(raw), true);
		assert.equal(key.matches('ajkey_constant_time_check_43'), false);
		assert.equal(key.matches('short'), false);
		assert.equal(key.withSecret((s) => s.length), raw.length);
		assert.equal(
			key.redactFrom(`Authorization failed for ${raw} at endpoint`),
			'Authorization failed for [REDACTED] at endpoint',
		);
	});

	it('rejects empty, short, non-string, whitespace, and control-character API keys', () => {
		for (const bad of ['', '   ', 'abc', 'ajkey_has space', 'ajkey_crlf\r\n', 'ajkey_nul\u0000', null, 12345]) {
			assert.equal(ApiKey.parse(bad), null, `expected ApiKey.parse(${JSON.stringify(bad)}) to fail`);
		}
	});
});

describe('Boundary config parser', () => {
	it('parses valid credentials and applies canonical defaults', () => {
		const parsed = parseArcjetConfig({
			apiKey: 'ajkey_valid_test_1234',
			baseUrl: '',
		});
		assert.equal(parsed.ok, true);
		assert.equal(parsed.value.baseUrl.value, DEFAULT_DECIDE_BASE_URL);
		assert.equal(parsed.value.timeoutMs.value, DEFAULT_TIMEOUT_MS);
		assert.equal(parsed.value.httpVersion, '2');
	});

	it('normalizes trailing slash on custom Decide baseUrl', () => {
		const parsed = parseArcjetConfig({
			apiKey: 'ajkey_valid_test_1234',
			baseUrl: 'http://127.0.0.1:8080/custom///',
			timeoutMs: 1500,
			httpVersion: '1.1',
		});
		assert.equal(parsed.ok, true);
		assert.equal(parsed.value.baseUrl.value, 'http://127.0.0.1:8080/custom');
		assert.equal(parsed.value.timeoutMs.value, 1500);
		assert.equal(parsed.value.httpVersion, '1.1');
	});

	it('rejects invalid URLs, embedded credentials, non-HTTP schemes, and out-of-range timeouts', () => {
		assert.equal(DecideUrl.parse('file:///etc/passwd').ok, false);
		assert.equal(DecideUrl.parse('https://user:pass@decide.arcjet.com').ok, false);
		assert.equal(DecideUrl.parse('https://decide.arcjet.com?foo=bar').ok, false);
		assert.equal(DecideUrl.parse('not a url').ok, false);

		assert.equal(TimeoutMs.parse(50).ok, false);
		assert.equal(TimeoutMs.parse(30_001).ok, false);
		assert.equal(TimeoutMs.parse(1500.5).ok, false);

		const badHttp = parseArcjetConfig({
			apiKey: 'ajkey_valid_test_1234',
			httpVersion: '3',
		});
		assert.equal(badHttp.ok, false);
		assert.equal(badHttp.error.code, 'INVALID_HTTP_VERSION');
	});
});

describe('Boundary request parser and typed primitives', () => {
	it('validates IPv4, IPv6, duration specs, and positive integers at the boundary', () => {
		assert.equal(ClientIp.parse('93.184.216.34').ok, true);
		assert.equal(ClientIp.parse('2001:db8::1').ok, true);
		assert.equal(ClientIp.parse('not-an-ip').ok, false);
		assert.equal(ClientIp.parse('127.0.0.1\r\n').ok, false);
		assert.equal(ClientIp.parse('127.0.0.1\r\nX-Injected: 1').ok, false);
		assert.equal(DecideUrl.parse('https://decide.arcjet.com\r\n').ok, false);

		assert.equal(DurationSpec.parse('60s', 'interval').ok, true);
		assert.equal(DurationSpec.parse('1h30m', 'interval').ok, true);
		assert.equal(DurationSpec.parse(120, 'interval').ok, true);
		assert.equal(DurationSpec.parse('0s', 'interval').ok, false);
		assert.equal(DurationSpec.parse('5w', 'interval').ok, false);

		assert.equal(PositiveInt.parse(1, 'max').ok, true);
		assert.equal(PositiveInt.parse(0, 'max').ok, false);
		assert.equal(PositiveInt.parse(-3, 'max').ok, false);
		assert.equal(PositiveInt.parse(1.5, 'max').ok, false);
	});

	it('rejects malformed operation inputs with named error codes', () => {
		assert.equal(parseGuardrailRequest({ operation: 'unknown' }).error.code, 'INVALID_OPERATION');
		assert.equal(
			parseGuardrailRequest({ operation: 'shield', mode: 'INVALID' }).error.code,
			'INVALID_MODE',
		);
		assert.equal(
			parseGuardrailRequest({ operation: 'detectBot', userAgent: '' }).error.code,
			'INVALID_USER_AGENT',
		);
		assert.equal(
			parseGuardrailRequest({
				operation: 'detectBot',
				userAgent: 'curl/8.0',
				bots: ['SIGNED_BOT:http://insecure.example/.well-known/http-message-signatures-directory'],
			}).error.code,
			'INVALID_BOT_RULES',
		);
		assert.equal(
			parseGuardrailRequest({
				operation: 'validateEmail',
				email: 'alice@example.com',
				emailTypes: ['NOT_A_TYPE'],
			}).error.code,
			'INVALID_EMAIL_RULES',
		);
		assert.equal(
			parseGuardrailRequest({
				operation: 'rateLimit',
				rateLimitAlgorithm: 'TOKEN_BUCKET',
				refillRate: 5,
				interval: '60s',
				capacity: 10,
				characteristicName: 'userId',
				characteristicValue: '',
			}).error.code,
			'INVALID_CHARACTERISTIC',
		);
		assert.equal(
			parseGuardrailRequest({
				operation: 'sensitiveInfo',
				text: 'hello',
				sensitiveInfoEntities: ['SSN'],
			}).error.code,
			'INVALID_SENSITIVE_INFO_RULES',
		);
		assert.equal(
			parseGuardrailRequest({
				operation: 'detectPromptInjection',
				promptMessage: '   ',
			}).error.code,
			'INVALID_PROMPT_MESSAGE',
		);
	});
});
