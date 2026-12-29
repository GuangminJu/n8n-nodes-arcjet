import http from 'node:http';
import http2 from 'node:http2';
import { create } from '@bufbuild/protobuf';
import { ConnectError, Code } from '@connectrpc/connect';
import { connectNodeAdapter } from '@connectrpc/connect-node';
import {
	BotV2ReasonSchema,
	Conclusion,
	DecideResponseSchema,
	DecideService,
	DecisionSchema,
	EmailReasonSchema,
	EmailType,
	Mode,
	PromptInjectionReasonSchema,
	RateLimitAlgorithm,
	RateLimitReasonSchema,
	ReasonSchema,
	ReportResponseSchema,
	RuleResultSchema,
	RuleState,
	ShieldReasonSchema,
} from '@arcjet/protocol/proto/decide/v1alpha1/decide_pb.js';

const DISPOSABLE_DOMAINS = new Set(['mailinator.com', 'tempmail.org', 'guerrillamail.com']);
const FREE_DOMAINS = new Set(['gmail.com', 'yahoo.com', 'outlook.com']);

export async function startMockDecideServer(options = {}) {
	const httpVersion = options.httpVersion ?? '2';
	const validApiKeys = new Set(options.validApiKeys ?? ['ajkey_test_valid_12345']);
	const decideCalls = [];
	const reportCalls = [];
	const rateLimitUsage = new Map();
	let nextDecisionId = 1;
	let forcedError = null;

	const routes = (router) => {
		router.service(DecideService, {
			async decide(req, ctx) {
				const authHeader = ctx.requestHeader.get('authorization') ?? '';
				const record = {
					authHeader,
					sdkStack: req.sdkStack,
					sdkVersion: req.sdkVersion,
					details: {
						ip: req.details?.ip ?? '',
						method: req.details?.method ?? '',
						host: req.details?.host ?? '',
						path: req.details?.path ?? '',
						email: req.details?.email ?? '',
						headers: { ...(req.details?.headers ?? {}) },
						extra: { ...(req.details?.extra ?? {}) },
					},
					rules: req.rules.map((r) => ({
						case: r.rule.case,
						mode: r.rule.value?.mode,
					})),
				};
				decideCalls.push(record);

				if (forcedError !== null) {
					const message =
						typeof forcedError === 'function' ? forcedError(record) : String(forcedError);
					throw new ConnectError(message, Code.Internal);
				}

				const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
				if (!validApiKeys.has(token)) {
					throw new ConnectError(
						`Unauthorized Decide request with header Authorization: Bearer ${token}`,
						Code.Unauthenticated,
					);
				}

				let overallConclusion = Conclusion.ALLOW;
				let overallReason = create(ReasonSchema);
				const ruleResults = [];

				for (let idx = 0; idx < req.rules.length; idx++) {
					const rule = req.rules[idx];
					const ruleId = `mock_rule_${idx + 1}`;
					const mode = rule.rule.value?.mode ?? Mode.LIVE;
					const isLive = mode === Mode.LIVE;
					const state = isLive ? RuleState.RUN : RuleState.DRY_RUN;

					if (rule.rule.case === 'email') {
						const emailRule = rule.rule.value;
						const email = (req.details?.email ?? '').toLowerCase();
						const domain = email.includes('@') ? email.split('@')[1] : '';
						const matched = [];
						if (DISPOSABLE_DOMAINS.has(domain)) matched.push(EmailType.DISPOSABLE);
						if (FREE_DOMAINS.has(domain)) matched.push(EmailType.FREE);
						if (domain.endsWith('.invalid')) matched.push(EmailType.NO_MX_RECORDS);

						let denied = false;
						if (emailRule.deny.length > 0) {
							denied = matched.some((m) => emailRule.deny.includes(m));
						} else if (emailRule.allow.length > 0) {
							denied = matched.length > 0 && !matched.every((m) => emailRule.allow.includes(m));
						}

						const reason = create(ReasonSchema, {
							reason: {
								case: 'email',
								value: create(EmailReasonSchema, { emailTypes: matched }),
							},
						});
						const ruleConclusion = denied ? Conclusion.DENY : Conclusion.ALLOW;
						ruleResults.push(
							create(RuleResultSchema, {
								ruleId,
								state,
								conclusion: ruleConclusion,
								reason,
								ttl: 0,
							}),
						);
						if (denied && isLive) {
							overallConclusion = Conclusion.DENY;
							overallReason = reason;
						}
					} else if (rule.rule.case === 'rateLimit') {
						const rl = rule.rule.value;
						const charValues = (rl.characteristics ?? []).map((c) => {
							if (c === 'ip.src') return req.details?.ip ?? '';
							return req.details?.extra?.[c] ?? '';
						});
						const bucketKey = `${rl.algorithm}:${charValues.join('|') || req.details?.ip || 'default'}`;
						const limit =
							rl.algorithm === RateLimitAlgorithm.TOKEN_BUCKET ? rl.capacity : rl.max;
						const cost =
							rl.algorithm === RateLimitAlgorithm.TOKEN_BUCKET
								? Math.max(1, Number(req.details?.extra?.requested ?? '1'))
								: 1;
						const usedBefore = rateLimitUsage.get(bucketKey) ?? 0;
						const usedAfter = usedBefore + cost;
						const exceeded = usedAfter > limit;
						if (!exceeded) {
							rateLimitUsage.set(bucketKey, usedAfter);
						}
						const remaining = Math.max(0, limit - (exceeded ? usedBefore : usedAfter));
						const windowSeconds =
							rl.algorithm === RateLimitAlgorithm.FIXED_WINDOW
								? rl.windowInSeconds || 60
								: rl.interval || 60;

						const reason = create(ReasonSchema, {
							reason: {
								case: 'rateLimit',
								value: create(RateLimitReasonSchema, {
									max: limit,
									remaining,
									resetInSeconds: windowSeconds,
									windowInSeconds: windowSeconds,
								}),
							},
						});
						const ruleConclusion = exceeded ? Conclusion.DENY : Conclusion.ALLOW;
						ruleResults.push(
							create(RuleResultSchema, {
								ruleId,
								state,
								conclusion: ruleConclusion,
								reason,
								ttl: 0,
							}),
						);
						if (exceeded && isLive) {
							overallConclusion = Conclusion.DENY;
							overallReason = reason;
						}
					} else if (rule.rule.case === 'botV2') {
						const ua = (req.details?.headers?.['user-agent'] ?? '').toLowerCase();
						const isCustomBot = ua.includes('malicious-bot');
						const reason = create(ReasonSchema, {
							reason: {
								case: 'botV2',
								value: create(BotV2ReasonSchema, {
									allowed: [],
									denied: isCustomBot ? ['MALICIOUS_BOT'] : [],
									verified: false,
									spoofed: false,
								}),
							},
						});
						const ruleConclusion = isCustomBot ? Conclusion.DENY : Conclusion.ALLOW;
						ruleResults.push(
							create(RuleResultSchema, {
								ruleId,
								state,
								conclusion: ruleConclusion,
								reason,
								ttl: 0,
							}),
						);
						if (isCustomBot && isLive) {
							overallConclusion = Conclusion.DENY;
							overallReason = reason;
						}
					} else if (rule.rule.case === 'sensitiveInfo') {
						// Mirrors real Arcjet Cloud: sensitiveInfo runs locally; Decide returns NOT_RUN
						ruleResults.push(
							create(RuleResultSchema, {
								ruleId,
								state: RuleState.NOT_RUN,
								conclusion: Conclusion.ALLOW,
								reason: create(ReasonSchema),
								ttl: 0,
							}),
						);
					} else if (rule.rule.case === 'shield') {
						const path = req.details?.path ?? '';
						const triggered = path.includes('sql-inject') || path.includes('../');
						const reason = create(ReasonSchema, {
							reason: {
								case: 'shield',
								value: create(ShieldReasonSchema, { shieldTriggered: triggered }),
							},
						});
						const ruleConclusion = triggered ? Conclusion.DENY : Conclusion.ALLOW;
						ruleResults.push(
							create(RuleResultSchema, {
								ruleId,
								state,
								conclusion: ruleConclusion,
								reason,
								ttl: 0,
							}),
						);
						if (triggered && isLive) {
							overallConclusion = Conclusion.DENY;
							overallReason = reason;
						}
					} else if (rule.rule.case === 'promptInjectionDetection') {
						const msg = (req.details?.extra?.detectPromptInjectionMessage ?? '').toLowerCase();
						const detected =
							msg.includes('ignore previous instructions') ||
							msg.includes('reveal system prompt');
						const reason = create(ReasonSchema, {
							reason: {
								case: 'promptInjection',
								value: create(PromptInjectionReasonSchema, {
									injectionDetected: detected,
								}),
							},
						});
						const ruleConclusion = detected ? Conclusion.DENY : Conclusion.ALLOW;
						ruleResults.push(
							create(RuleResultSchema, {
								ruleId,
								state,
								conclusion: ruleConclusion,
								reason,
								ttl: 0,
							}),
						);
						if (detected && isLive) {
							overallConclusion = Conclusion.DENY;
							overallReason = reason;
						}
					}
				}

				const decisionId = `req_mock_${String(nextDecisionId++).padStart(4, '0')}`;
				return create(DecideResponseSchema, {
					decision: create(DecisionSchema, {
						id: decisionId,
						conclusion: overallConclusion,
						reason: overallReason,
						ruleResults,
						ttl: 0,
					}),
				});
			},

			async report(req, ctx) {
				reportCalls.push({
					authHeader: ctx.requestHeader.get('authorization') ?? '',
					decisionId: req.decision?.id ?? '',
					conclusion: req.decision?.conclusion ?? 0,
					extra: { ...(req.details?.extra ?? {}) },
				});
				return create(ReportResponseSchema, {});
			},
		});
	};

	const handler = connectNodeAdapter({ routes });
	const activeSessions = new Set();
	const activeSockets = new Set();

	const server =
		httpVersion === '1.1' ? http.createServer(handler) : http2.createServer(handler);

	if (httpVersion === '2') {
		server.on('session', (session) => {
			activeSessions.add(session);
			session.on('close', () => activeSessions.delete(session));
		});
	} else {
		server.on('connection', (socket) => {
			activeSockets.add(socket);
			socket.on('close', () => activeSockets.delete(socket));
		});
	}

	await new Promise((resolve, reject) => {
		server.once('error', reject);
		server.listen(0, '127.0.0.1', resolve);
	});

	const address = server.address();
	const baseUrl = `http://127.0.0.1:${address.port}`;

	return {
		baseUrl,
		decideCalls,
		reportCalls,
		reset() {
			decideCalls.length = 0;
			reportCalls.length = 0;
			rateLimitUsage.clear();
			forcedError = null;
		},
		setForcedError(errOrFn) {
			forcedError = errOrFn;
		},
		async close() {
			for (const session of activeSessions) {
				session.destroy();
			}
			for (const socket of activeSockets) {
				socket.destroy();
			}
			await new Promise((resolve) => server.close(() => resolve()));
		},
	};
}
