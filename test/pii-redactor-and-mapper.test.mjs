import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { describe, it } from 'node:test';

const require = createRequire(import.meta.url);
const {
	ApiKey,
	mapDecisionToOutcome,
	redactDetectedSpans,
	scrubErrorMessage,
	scrubSecrets,
} = require('../dist/index.js');

describe('Functional core: PII span redactor', () => {
	it('redacts multiple spans with typedPlaceholder, genericPlaceholder, and mask styles', () => {
		const text = 'Reach alice@example.com at 192.0.2.10 immediately.';
		const spans = [
			{ start: 27, end: 37, identifiedType: 'IP_ADDRESS' },
			{ start: 6, end: 23, identifiedType: 'EMAIL' },
		];

		const typed = redactDetectedSpans(text, spans, 'typedPlaceholder');
		assert.equal(typed.redactedText, 'Reach [REDACTED_EMAIL] at [REDACTED_IP_ADDRESS] immediately.');
		assert.equal(typed.redactedCount, 2);
		assert.equal(typed.redactions[0].identifiedType, 'EMAIL');
		assert.equal(typed.redactions[1].identifiedType, 'IP_ADDRESS');

		const generic = redactDetectedSpans(text, spans, 'genericPlaceholder');
		assert.equal(generic.redactedText, 'Reach [REDACTED] at [REDACTED] immediately.');

		const masked = redactDetectedSpans(text, spans, 'mask');
		assert.equal(masked.redactedText, 'Reach ************ at ********** immediately.');
	});

	it('handles overlapping, out-of-bounds, and empty spans deterministically', () => {
		const text = 'secret@example.com';
		const overlapping = [
			{ start: 0, end: 18, identifiedType: 'EMAIL' },
			{ start: 6, end: 12, identifiedType: 'EMAIL' },
			{ start: -5, end: 0, identifiedType: 'EMAIL' },
		];
		const out = redactDetectedSpans(text, overlapping, 'typedPlaceholder');
		assert.equal(out.redactedText, '[REDACTED_EMAIL]');
		assert.equal(out.redactedCount, 1);

		const clean = redactDetectedSpans('no pii here', [], 'typedPlaceholder');
		assert.equal(clean.redactedText, 'no pii here');
		assert.equal(clean.redactedCount, 0);
	});
});

describe('Functional core: secret scrubber and decision mapper', () => {
	it('scrubs exact ApiKey value, ajkey_* tokens, and Bearer tokens from error text', () => {
		const key = ApiKey.parse('custom_secret_token_xyz');
		assert.ok(key !== null);
		const dirty =
			'RPC failed: custom_secret_token_xyz / ajkey_live_abc12345 / Authorization: Bearer tok_99999';
		const scrubbed = scrubSecrets(dirty, key);

		assert.equal(scrubbed.includes('custom_secret_token_xyz'), false);
		assert.equal(scrubbed.includes('ajkey_live_abc12345'), false);
		assert.equal(scrubbed.includes('tok_99999'), false);
		assert.equal(
			scrubbed,
			'RPC failed: [REDACTED] / [REDACTED] / Authorization: Bearer [REDACTED]',
		);

		const errMsg = scrubErrorMessage(new Error(`Leaked ${'custom_secret_token_xyz'}`), key);
		assert.equal(errMsg, 'Leaked [REDACTED]');
	});

	it('maps DRY_RUN sensitiveInfo with captured spans into allow + action=redact', () => {
		const outcome = mapDecisionToOutcome({
			decision: {
				id: 'req_1',
				conclusion: 'ALLOW',
				ttl: 0,
				reason: { type: 'NONE' },
				results: [],
			},
			operation: 'sensitiveInfo',
			mode: 'DRY_RUN',
			failurePolicy: 'failOpen',
			sensitiveInfo: {
				text: 'My email is bob@example.com',
				redact: true,
				redactionStyle: 'typedPlaceholder',
				captured: {
					allowed: [],
					denied: [{ start: 12, end: 27, identifiedType: 'EMAIL' }],
				},
			},
		});

		assert.equal(outcome.allowed, true);
		assert.equal(outcome.denied, false);
		assert.equal(outcome.action, 'redact');
		assert.equal(outcome.redacted, true);
		assert.equal(outcome.redactedText, 'My email is [REDACTED_EMAIL]');
		assert.equal(outcome.reason.type, 'SENSITIVE_INFO');
		assert.equal(outcome.detectedEntities.length, 1);
	});

	it('honors failOpen vs failClosed and scrubs secret-bearing error reasons', () => {
		const key = ApiKey.parse('ajkey_secret_for_error_test');
		const baseErrorDecision = {
			id: '',
			conclusion: 'ERROR',
			ttl: 0,
			reason: { type: 'ERROR', message: 'Upstream rejected ajkey_secret_for_error_test' },
			results: [],
		};

		const openOutcome = mapDecisionToOutcome({
			decision: baseErrorDecision,
			operation: 'rateLimit',
			mode: 'LIVE',
			failurePolicy: 'failOpen',
			apiKey: key,
		});
		assert.equal(openOutcome.allowed, true);
		assert.equal(openOutcome.denied, false);
		assert.equal(openOutcome.action, 'error');
		assert.equal(openOutcome.error.includes('ajkey_secret_for_error_test'), false);

		const closedOutcome = mapDecisionToOutcome({
			decision: baseErrorDecision,
			operation: 'rateLimit',
			mode: 'LIVE',
			failurePolicy: 'failClosed',
			apiKey: key,
		});
		assert.equal(closedOutcome.allowed, false);
		assert.equal(closedOutcome.denied, true);
		assert.equal(closedOutcome.action, 'error');
		assert.equal(closedOutcome.error.includes('ajkey_secret_for_error_test'), false);
	});
});
