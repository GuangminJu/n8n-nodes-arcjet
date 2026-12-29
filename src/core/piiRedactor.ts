import type {
	DetectedEntitySpan,
	RedactionOutput,
	RedactionRecord,
} from '../domain/guardrailOutcome';
import type { RedactionStyle } from '../domain/guardrailRequest';
import { assertNever } from '../domain/primitives';

function formatReplacement(
	entityType: string,
	spanLength: number,
	style: RedactionStyle,
): string {
	switch (style) {
		case 'typedPlaceholder':
			return `[REDACTED_${entityType}]`;
		case 'genericPlaceholder':
			return '[REDACTED]';
		case 'mask': {
			const maskLength = Math.min(Math.max(spanLength, 3), 12);
			return '*'.repeat(maskLength);
		}
		default:
			return assertNever(style);
	}
}

export function normalizeEntitySpans(
	textLength: number,
	spans: readonly DetectedEntitySpan[],
): readonly DetectedEntitySpan[] {
	const valid = spans
		.map((span) => ({
			start: Math.max(0, Math.min(textLength, Math.trunc(span.start))),
			end: Math.max(0, Math.min(textLength, Math.trunc(span.end))),
			identifiedType: span.identifiedType,
		}))
		.filter((span) => span.end > span.start)
		.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));

	const nonOverlapping: DetectedEntitySpan[] = [];
	let lastEnd = 0;
	for (const span of valid) {
		if (span.start < lastEnd) {
			continue;
		}
		nonOverlapping.push(span);
		lastEnd = span.end;
	}
	return nonOverlapping;
}

export function redactDetectedSpans(
	text: string,
	spans: readonly DetectedEntitySpan[],
	style: RedactionStyle,
): RedactionOutput {
	const normalized = normalizeEntitySpans(text.length, spans);
	if (normalized.length === 0) {
		return {
			redactedText: text,
			redactedCount: 0,
			redactions: [],
		};
	}

	const parts: string[] = [];
	const redactions: RedactionRecord[] = [];
	let cursor = 0;

	for (const span of normalized) {
		if (span.start > cursor) {
			parts.push(text.slice(cursor, span.start));
		}
		const replacement = formatReplacement(span.identifiedType, span.end - span.start, style);
		parts.push(replacement);
		redactions.push({
			identifiedType: span.identifiedType,
			start: span.start,
			end: span.end,
			replacement,
		});
		cursor = span.end;
	}

	if (cursor < text.length) {
		parts.push(text.slice(cursor));
	}

	return {
		redactedText: parts.join(''),
		redactedCount: redactions.length,
		redactions,
	};
}
