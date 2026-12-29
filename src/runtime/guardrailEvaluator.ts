import type { ArcjetReason, ArcjetRuleResult } from '@arcjet/protocol';
import type { SensitiveInfoEntity } from '@arcjet/analyze';
import {
	mapDecisionToOutcome,
	type DecisionSnapshot,
	type SensitiveInfoCapture,
} from '../core/decisionMapper';
import { scrubErrorMessage } from '../core/secretScrubber';
import type {
	DetectedEntitySpan,
	GuardrailOutcome,
	ReasonSummary,
	RuleResultSummary,
} from '../domain/guardrailOutcome';
import type { ArcjetConfig, GuardrailRequest } from '../domain/guardrailRequest';
import { assertNever } from '../domain/primitives';
import {
	loadArcjetSdk,
	type ArcjetDecision,
	type ArcjetLogger,
	type ArcjetNodeRequest,
	type SensitiveInfoBackend,
} from './arcjetLoader';
import type { ArcjetRemoteHandle } from './arcjetTransport';

const SILENT_LOGGER: ArcjetLogger = Object.freeze({
	debug: () => undefined,
	info: () => undefined,
	warn: () => undefined,
	error: () => undefined,
});

function entityTagToProtocolName(entity: SensitiveInfoEntity): string {
	switch (entity.tag) {
		case 'email':
			return 'EMAIL';
		case 'phone-number':
			return 'PHONE_NUMBER';
		case 'ip-address':
			return 'IP_ADDRESS';
		case 'credit-card-number':
			return 'CREDIT_CARD_NUMBER';
		case 'custom':
			return entity.val;
	}
}

function summarizeReason(reason: ArcjetReason): ReasonSummary {
	if (reason.isEmail()) {
		return {
			type: 'EMAIL',
			emailTypes: [...reason.emailTypes],
		};
	}
	if (reason.isRateLimit()) {
		return {
			type: 'RATE_LIMIT',
			max: reason.max,
			remaining: reason.remaining,
			reset: reason.reset,
			window: reason.window,
			...(reason.resetTime instanceof Date
				? { resetTime: reason.resetTime.toISOString() }
				: {}),
		};
	}
	if (reason.isBot()) {
		return {
			type: 'BOT',
			allowed: [...reason.allowed],
			denied: [...reason.denied],
			verified: reason.verified,
			spoofed: reason.spoofed,
		};
	}
	if (reason.isSensitiveInfo()) {
		return {
			type: 'SENSITIVE_INFO',
			allowed: reason.allowed.map((span) => ({
				start: span.start,
				end: span.end,
				identifiedType: span.identifiedType,
			})),
			denied: reason.denied.map((span) => ({
				start: span.start,
				end: span.end,
				identifiedType: span.identifiedType,
			})),
		};
	}
	if (reason.isShield()) {
		return {
			type: 'SHIELD',
			shieldTriggered: reason.shieldTriggered,
		};
	}
	if (reason.isPromptInjection()) {
		return {
			type: 'PROMPT_INJECTION_DETECTION',
			injectionDetected: reason.injectionDetected,
		};
	}
	if (reason.isError()) {
		return {
			type: 'ERROR',
			message: reason.message,
		};
	}
	return { type: 'NONE' };
}

function summarizeRuleResult(ruleResult: ArcjetRuleResult): RuleResultSummary {
	return {
		ruleId: ruleResult.ruleId,
		state: ruleResult.state,
		conclusion: ruleResult.conclusion,
		ttl: ruleResult.ttl,
		reason: summarizeReason(ruleResult.reason),
	};
}

function toDecisionSnapshot(decision: ArcjetDecision): DecisionSnapshot {
	return {
		id: decision.id,
		conclusion: decision.conclusion,
		ttl: decision.ttl,
		reason: summarizeReason(decision.reason),
		results: decision.results.map(summarizeRuleResult),
	};
}

function buildNodeRequest(request: GuardrailRequest): ArcjetNodeRequest {
	return {
		method: request.context.method,
		url: request.context.path,
		headers: { ...request.context.headers },
	};
}

export async function evaluateGuardrail(
	request: GuardrailRequest,
	config: ArcjetConfig,
	remoteHandle: ArcjetRemoteHandle,
): Promise<GuardrailOutcome> {
	const sdk = await loadArcjetSdk();
	const nodeRequest = buildNodeRequest(request);
	const ipSrc = request.context.clientIp.value;

	let capturedSensitiveInfo: SensitiveInfoCapture | undefined;

	try {
		const decision = await (async (): Promise<ArcjetDecision> => {
			switch (request.operation) {
				case 'validateEmail': {
					const emailRule =
						request.policy === 'deny'
							? sdk.validateEmail({
									mode: request.mode,
									deny: [...request.emailTypes],
									requireTopLevelDomain: request.requireTopLevelDomain,
									allowDomainLiteral: request.allowDomainLiteral,
								})
							: sdk.validateEmail({
									mode: request.mode,
									allow: [...request.emailTypes],
									requireTopLevelDomain: request.requireTopLevelDomain,
									allowDomainLiteral: request.allowDomainLiteral,
								});
					const aj = config.apiKey.withSecret((key) =>
						sdk.arcjet({
							key,
							client: remoteHandle.client,
							log: SILENT_LOGGER,
							rules: [emailRule],
						}),
					);
					return aj.protect(nodeRequest, {
						ipSrc,
						email: request.email,
					});
				}

				case 'rateLimit': {
					const characteristics = request.characteristic
						? [request.characteristic.name]
						: undefined;
					const extraCharProps: Record<string, string> = request.characteristic
						? { [request.characteristic.name]: request.characteristic.value }
						: {};
					const alg = request.algorithmConfig;

					if (alg.algorithm === 'TOKEN_BUCKET') {
						const rule = sdk.tokenBucket({
							mode: request.mode,
							refillRate: alg.refillRate.value,
							interval: alg.interval.value,
							capacity: alg.capacity.value,
							...(characteristics !== undefined ? { characteristics } : {}),
						});
						const aj = config.apiKey.withSecret((key) =>
							sdk.arcjet({
								key,
								client: remoteHandle.client,
								log: SILENT_LOGGER,
								rules: [rule],
							}),
						);
						return aj.protect(nodeRequest, {
							ipSrc,
							requested: alg.requested.value,
							...extraCharProps,
						});
					}

					if (alg.algorithm === 'FIXED_WINDOW') {
						const rule = sdk.fixedWindow({
							mode: request.mode,
							window: alg.window.value,
							max: alg.max.value,
							...(characteristics !== undefined ? { characteristics } : {}),
						});
						const aj = config.apiKey.withSecret((key) =>
							sdk.arcjet({
								key,
								client: remoteHandle.client,
								log: SILENT_LOGGER,
								rules: [rule],
							}),
						);
						return aj.protect(nodeRequest, {
							ipSrc,
							...extraCharProps,
						});
					}

					const rule = sdk.slidingWindow({
						mode: request.mode,
						interval: alg.interval.value,
						max: alg.max.value,
						...(characteristics !== undefined ? { characteristics } : {}),
					});
					const aj = config.apiKey.withSecret((key) =>
						sdk.arcjet({
							key,
							client: remoteHandle.client,
							log: SILENT_LOGGER,
							rules: [rule],
						}),
					);
					return aj.protect(nodeRequest, {
						ipSrc,
						...extraCharProps,
					});
				}

				case 'detectBot': {
					const botRule =
						request.policy === 'allow'
							? sdk.detectBot({
									mode: request.mode,
									allow: [...request.bots] as never,
								})
							: sdk.detectBot({
									mode: request.mode,
									deny: [...request.bots] as never,
								});
					const aj = config.apiKey.withSecret((key) =>
						sdk.arcjet({
							key,
							client: remoteHandle.client,
							log: SILENT_LOGGER,
							rules: [botRule],
						}),
					);
					return aj.protect(nodeRequest, { ipSrc });
				}

				case 'sensitiveInfo': {
					// Single-pass capturing backend around @arcjet/analyze WASM so DRY_RUN
					// decisions retain exact detected spans for downstream PII redaction.
					const capturingBackend: SensitiveInfoBackend = {
						async detect(context, value, entities, options) {
							const result = await sdk.detectSensitiveInfo(
								{ log: context.log, characteristics: [] },
								value,
								entities,
								options?.contextWindowSize ?? 1,
								options?.detect,
							);
							const toSpans = (
								items: readonly { start: number; end: number; identifiedType: SensitiveInfoEntity }[],
							): DetectedEntitySpan[] =>
								items.map((item) => ({
									start: item.start,
									end: item.end,
									identifiedType: entityTagToProtocolName(item.identifiedType),
								}));
							capturedSensitiveInfo = {
								allowed: toSpans(result.allowed),
								denied: toSpans(result.denied),
							};
							return result;
						},
					};

					const sensitiveRule =
						request.policy === 'deny'
							? sdk.sensitiveInfo({
									mode: request.mode,
									deny: [...request.entities],
									backend: capturingBackend,
								})
							: sdk.sensitiveInfo({
									mode: request.mode,
									allow: [...request.entities],
									backend: capturingBackend,
								});

					const aj = config.apiKey.withSecret((key) =>
						sdk.arcjet({
							key,
							client: remoteHandle.client,
							log: SILENT_LOGGER,
							rules: [sensitiveRule],
						}),
					);
					return aj.protect(nodeRequest, {
						ipSrc,
						sensitiveInfoValue: request.text,
					});
				}

				case 'shield': {
					const aj = config.apiKey.withSecret((key) =>
						sdk.arcjet({
							key,
							client: remoteHandle.client,
							log: SILENT_LOGGER,
							rules: [sdk.shield({ mode: request.mode })],
						}),
					);
					return aj.protect(nodeRequest, { ipSrc });
				}

				case 'detectPromptInjection': {
					const aj = config.apiKey.withSecret((key) =>
						sdk.arcjet({
							key,
							client: remoteHandle.client,
							log: SILENT_LOGGER,
							rules: [sdk.detectPromptInjection({ mode: request.mode })],
						}),
					);
					return aj.protect(nodeRequest, {
						ipSrc,
						detectPromptInjectionMessage: request.message,
					});
				}

				default:
					return assertNever(request);
			}
		})();

		return mapDecisionToOutcome({
			decision: toDecisionSnapshot(decision),
			operation: request.operation,
			mode: request.mode,
			failurePolicy: request.execution.failurePolicy,
			apiKey: config.apiKey,
			...(request.operation === 'sensitiveInfo'
				? {
						sensitiveInfo: {
							text: request.text,
							redact: request.redact,
							redactionStyle: request.redactionStyle,
							captured: capturedSensitiveInfo,
						},
					}
				: {}),
		});
	} catch (error) {
		const message = scrubErrorMessage(error, config.apiKey);
		return mapDecisionToOutcome({
			decision: {
				id: '',
				conclusion: 'ERROR',
				ttl: 0,
				reason: { type: 'ERROR', message },
				results: [],
			},
			operation: request.operation,
			mode: request.mode,
			failurePolicy: request.execution.failurePolicy,
			apiKey: config.apiKey,
			...(request.operation === 'sensitiveInfo'
				? {
						sensitiveInfo: {
							text: request.text,
							redact: request.redact,
							redactionStyle: request.redactionStyle,
							captured: capturedSensitiveInfo,
						},
					}
				: {}),
		});
	}
}
